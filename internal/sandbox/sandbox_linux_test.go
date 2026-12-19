// Copyright (C) 2026 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package sandbox_test

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/podomy/concord/internal/sandbox"
)

// payloadSource is a static probe program run inside the sandbox. It
// prints one CHECK line per probe in world mode and exits 3 on any
// failure, so the test asserts on the printed lines.
const payloadSource = `package main

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var failures int

func check(name string, ok bool, detail string) {
	status := "PASS"
	if !ok {
		status = "FAIL"
		failures++
	}
	fmt.Printf("CHECK %s=%s %s\n", name, status, detail)
}

func main() {
	if len(os.Args) > 0 && os.Args[0] == "/interp" {
		fmt.Printf("interp-args=%s\n", strings.Join(os.Args, " "))
		return
	}
	mode := "world"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "sleep":
		signal.Ignore(syscall.SIGTERM)
		fmt.Println("ready")
		time.Sleep(30 * time.Second)
		return
	case "interp":
		fmt.Printf("interp-args=%s\n", strings.Join(os.Args, " "))
		return
	case "nested", "nested-child":
		runNested()
		return
	}
	runWorld()
	if failures > 0 {
		os.Exit(3)
	}
}

func runWorld() {
	check("pid1", os.Getpid() == 1, fmt.Sprintf("pid=%d", os.Getpid()))
	check("uid0", os.Getuid() == 0, fmt.Sprintf("uid=%d", os.Getuid()))
	marker, err := os.ReadFile("/marker")
	check("marker", err == nil && string(marker) == "rootfs-marker", fmt.Sprintf("err=%v", err))
	_, err = os.Stat("/hostmarker")
	check("hosthidden", os.IsNotExist(err), fmt.Sprintf("err=%v", err))
	check("hostenv", os.Getenv("SANDBOX_TEST_HOSTLEAK") == "", "leaked value present")
	check("specenv", os.Getenv("EXPECTED_ENV") == "yes42", os.Getenv("EXPECTED_ENV"))
	f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if err == nil {
		_, _ = f.WriteString("x")
		_ = f.Close()
	}
	check("devnull", err == nil, fmt.Sprintf("err=%v", err))
	err = os.WriteFile("/dev/shm/probe", []byte("shm"), 0o644)
	if err == nil {
		data, rerr := os.ReadFile("/dev/shm/probe")
		err = rerr
		if string(data) != "shm" {
			err = fmt.Errorf("shm content %q", data)
		}
		_ = os.Remove("/dev/shm/probe")
	}
	check("devshm", err == nil, fmt.Sprintf("err=%v", err))
	_, err = os.OpenFile("/proc/sysrq-trigger", os.O_WRONLY, 0)
	check("procro", err != nil, fmt.Sprintf("err=%v", err))
	err = unix.Mount("tmpfs", "/tmp", "tmpfs", 0, "")
	check("mountdenied", err == unix.EPERM, fmt.Sprintf("err=%v", err))
	_, _, errno := syscall.Syscall(syscall.SYS_PERSONALITY, 0xffffffff, 0, 0)
	check("personalityquery", errno == 0, fmt.Sprintf("errno=%v", errno))
	_, _, errno = syscall.Syscall(syscall.SYS_PERSONALITY, 0x0400000, 0, 0)
	check("personalityexec", errno == unix.EPERM, fmt.Sprintf("errno=%v", errno))
	_, _, ptraceErrno := syscall.Syscall(syscall.SYS_PTRACE, 16, 1, 0)
	check("ptracedenied", ptraceErrno == unix.EPERM, fmt.Sprintf("errno=%v", ptraceErrno))
	if fdText := os.Getenv("TEST_FD_CLOSED_NR"); fdText != "" {
		nr, _ := strconv.Atoi(fdText)
		_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(nr), uintptr(syscall.F_GETFD), 0)
		check("fdclosed", errno == syscall.EBADF, fmt.Sprintf("fd=%d errno=%v", nr, errno))
	}
}

func runNested() {
	if len(os.Args) > 1 && os.Args[1] == "nested-child" {
		err := unix.Mount("tmpfs", "/tmp", "tmpfs", 0, "")
		if err == unix.EPERM {
			fmt.Println("NESTED_MOUNT_DENIED")
			return
		}
		fmt.Printf("NESTED_MOUNT_UNEXPECTED err=%v\n", err)
		os.Exit(3)
	}
	// Clone into a nested user+mount namespace without id mappings:
	// the mapping files live on the read-only proc of the sandbox
	// pid namespace, and the inherited seccomp filter is the point
	// of the probe, not the mapping. The child has full caps inside
	// its nested userns but must still be denied mount by the filter
	// inherited across clone+exec.
	attr := &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
	}
	pid, err := syscall.ForkExec("/payload", []string{"/payload", "nested-child"}, &syscall.ProcAttr{
		Env:   []string{},
		Files: []uintptr{0, 1, 2},
		Sys:   attr,
	})
	if err != nil {
		fmt.Printf("NESTED_FORK_FAIL %v\n", err)
		os.Exit(3)
	}
	var ws syscall.WaitStatus
	_, err = syscall.Wait4(pid, &ws, 0, nil)
	if err != nil || !ws.Exited() || ws.ExitStatus() != 0 {
		fmt.Printf("NESTED_CHILD_FAIL err=%v status=%v\n", err, ws)
		os.Exit(3)
	}
}
`

// requireSandboxHost skips live tests when the host lacks the isolation basics.
func requireSandboxHost(t *testing.T, ctx context.Context) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("sandbox is linux-only")
	}
	err := sandbox.Probe(ctx, true)
	if err != nil {
		t.Skipf("host cannot provide sandbox isolation, skipping live run: %v", err)
	}
}

// buildPayload compiles the probe payload as a static binary.
func buildPayload(t *testing.T, ctx context.Context) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.go")
	err := os.WriteFile(src, []byte(payloadSource), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "payload")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", out, src) //nolint:gosec // test compiles a static fixture under t.TempDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build payload: %v: %s", err, output)
	}
	content, err := os.ReadFile(out) //nolint:gosec // compiled fixture under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// makeRootfs assembles a minimal rootfs holding the payload plus the
// given extra files, and returns its path.
func makeRootfs(t *testing.T, payload string, extra map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"proc", "dev", "tmp"} {
		err := os.Mkdir(filepath.Join(root, dir), 0o755) //nolint:gosec // rootfs fixture dirs under t.TempDir
		if err != nil {
			t.Fatal(err)
		}
	}
	files := map[string][]byte{
		"/payload": []byte(payload),
		"/marker":  []byte("rootfs-marker"),
	}
	for name, content := range extra {
		files[name] = []byte(content)
	}
	for name, content := range files {
		writeFixtureFile(t, root, name, content)
	}
	return root
}

// writeFixtureFile writes one rootfs fixture file with parents.
func writeFixtureFile(t *testing.T, root, name string, content []byte) {
	t.Helper()
	full := filepath.Join(root, name)
	err := os.MkdirAll(filepath.Dir(full), 0o755) //nolint:gosec // rootfs fixture dirs under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	mode := os.FileMode(0o644)
	if name == "/payload" || strings.HasSuffix(name, ".sh") {
		mode = 0o755
	}
	err = os.WriteFile(full, content, mode)
	if err != nil {
		t.Fatal(err)
	}
}

// runPayload starts one payload sandboxed and returns its output and status.
func runPayload(t *testing.T, ctx context.Context, spec sandbox.Spec) (string, sandbox.ExitStatus) {
	t.Helper()
	var out bytes.Buffer
	spec.Stdout = &out
	spec.Stderr = &out
	sb, err := sandbox.New(spec)
	if err != nil {
		t.Fatal(err)
	}
	err = sb.Start(ctx)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		_ = sb.Destroy() //nolint:errcheck // test teardown after Wait
	}()
	status, err := sb.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	return out.String(), status
}

// TestSandboxLiveWorld runs the probe payload and asserts every check.
func TestSandboxLiveWorld(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	t.Setenv("SANDBOX_TEST_HOSTLEAK", "leaked")

	leakFile := openLeakFile(t)
	defer func() {
		_ = leakFile.Close() //nolint:errcheck // test fixture
	}()

	root := makeRootfs(t, buildPayload(t, ctx), nil)
	out, status := runPayload(t, ctx, sandbox.Spec{
		Exec:    "/payload",
		Root:    root,
		Network: true,
		Env: []string{
			"EXPECTED_ENV=yes42",
			"TEST_FD_CLOSED_NR=" + strconv.Itoa(int(leakFile.Fd())),
		},
	})
	if status.Code != 0 {
		t.Fatalf("world payload exit %d, output:\n%s", status.Code, out)
	}
	assertWorldChecks(t, out)
}

// openLeakFile creates the cloexec-cleared fixture fd the world
// payload checks for inheritance closure.
func openLeakFile(t *testing.T) *os.File {
	t.Helper()
	leakFile, err := os.OpenFile(filepath.Join(t.TempDir(), "leak"), os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, leakFile.Fd(), syscall.F_SETFD, 0)
	if errno != 0 {
		t.Skipf("cannot clear cloexec on fixture fd: %v", errno)
	}
	return leakFile
}

// assertWorldChecks verifies every world-probe check line is present.
func assertWorldChecks(t *testing.T, out string) {
	t.Helper()
	for _, want := range []string{
		"CHECK pid1=PASS", "CHECK uid0=PASS", "CHECK marker=PASS", "CHECK hosthidden=PASS",
		"CHECK hostenv=PASS", "CHECK specenv=PASS", "CHECK devnull=PASS", "CHECK devshm=PASS",
		"CHECK procro=PASS", "CHECK mountdenied=PASS", "CHECK personalityquery=PASS",
		"CHECK personalityexec=PASS", "CHECK ptracedenied=PASS", "CHECK fdclosed=PASS",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in payload output:\n%s", want, out)
		}
	}
}

// TestSandboxLiveNestedMountDenied verifies a nested user namespace
// cannot mount inside the sandbox (seccomp denial is load-bearing).
func TestSandboxLiveNestedMountDenied(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)
	out, status := runPayload(t, ctx, sandbox.Spec{
		Exec: "/payload", Args: []string{"nested"}, Root: root, Network: true,
	})
	if status.Code != 0 {
		t.Fatalf("nested payload exit %d, output:\n%s", status.Code, out)
	}
	if !strings.Contains(out, "NESTED_MOUNT_DENIED") {
		t.Fatalf("nested mount not denied, output:\n%s", out)
	}
}

// TestSandboxLiveScriptEntrypoint verifies shebang entrypoints run
// with the interpreter resolved inside the pivoted root.
func TestSandboxLiveScriptEntrypoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), map[string]string{
		"/entry.sh": "#!/interp\n",
	})
	// The payload binary doubles as interpreter: copy it to /interp.
	payloadPath := filepath.Join(root, "payload")
	content, err := os.ReadFile(payloadPath) //nolint:gosec // compiled fixture inside the test rootfs
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(root, "interp"), content, 0o755) //nolint:gosec // executable fixture inside the test rootfs
	if err != nil {
		t.Fatal(err)
	}
	out, status := runPayload(t, ctx, sandbox.Spec{
		Exec: "/entry.sh", Args: []string{"hello"}, Root: root, Network: true,
	})
	if status.Code != 0 {
		t.Fatalf("script payload exit %d, output:\n%s", status.Code, out)
	}
	if !strings.Contains(out, "interp-args=/interp /entry.sh hello") {
		t.Fatalf("unexpected interp output:\n%s", out)
	}
}

// startSleepPayload launches the sleeping payload and waits for its
// ready banner through a pipe.
func startSleepPayload(t *testing.T, ctx context.Context, root string) sandbox.Sandbox {
	t.Helper()
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = readPipe.Close() //nolint:errcheck // test fixture
	}()
	sb, err := sandbox.New(sandbox.Spec{
		Exec: "/payload", Args: []string{"sleep"}, Root: root, Network: true, Stdout: writePipe, Stderr: writePipe,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = sb.Start(ctx)
	if err != nil {
		t.Fatalf("start sleep payload: %v", err)
	}
	_ = writePipe.Close() //nolint:errcheck // child holds its dup of the write end
	lineCh := make(chan string, 1)
	go func() {
		line, readErr := bufio.NewReader(readPipe).ReadString('\n')
		if readErr != nil {
			lineCh <- ""
			return
		}
		lineCh <- line
	}()
	select {
	case line := <-lineCh:
		if !strings.Contains(line, "ready") {
			t.Fatalf("payload banner = %q, want ready", line)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("payload did not report ready")
	}
	return sb
}

// TestSandboxLiveSignalAndDestroy covers Signal, memoized Wait, and
// idempotent Destroy on a sleeping payload.
func TestSandboxLiveSignalAndDestroy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)
	sb := startSleepPayload(t, ctx, root)

	err := sb.Signal(syscall.SIGTERM)
	if err != nil {
		t.Fatalf("signal: %v", err)
	}
	// The payload ignores SIGTERM, so Destroy must escalate to
	// SIGKILL against the namespace init.
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	status, err := sb.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !status.Signaled || status.Code != 128+int(syscall.SIGKILL) {
		t.Fatalf("status = %+v, want signaled SIGKILL", status)
	}
	again, err := sb.Wait()
	if err != nil || again != status {
		t.Fatalf("second wait = %+v, %v; want memoized %+v", again, err, status)
	}
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("second destroy: %v", err)
	}
}

// TestSandboxLiveDestroyWithInflightWait verifies Destroy still
// kills the run when a Wait call has already claimed the outcome
// but the reap is still pending.
func TestSandboxLiveDestroyWithInflightWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)
	sb := startSleepPayload(t, ctx, root)

	type waitResult struct {
		status sandbox.ExitStatus
		err    error
	}
	waitCh := make(chan waitResult, 1)
	go func() {
		status, err := sb.Wait()
		waitCh <- waitResult{status: status, err: err}
	}()
	// Give the Wait goroutine time to claim the outcome. Destroy must
	// still kill and join the reap, not skip both.
	time.Sleep(100 * time.Millisecond)
	err := sb.Destroy()
	if err != nil {
		t.Fatalf("destroy with inflight wait: %v", err)
	}
	select {
	case res := <-waitCh:
		if res.err != nil {
			t.Fatalf("wait: %v", res.err)
		}
		if !res.status.Signaled || res.status.Code != 128+int(syscall.SIGKILL) {
			t.Fatalf("status = %+v, want signaled SIGKILL", res.status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("wait did not return after destroy")
	}
}

// TestSandboxLiveDestroyAfterWait verifies the first Destroy after a
// completed Wait returns nil (the process is already reaped).
func TestSandboxLiveDestroyAfterWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)
	sb, err := sandbox.New(sandbox.Spec{Exec: "/payload", Args: []string{"interp"}, Root: root, Network: true})
	if err != nil {
		t.Fatal(err)
	}
	err = sb.Start(ctx)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	status, err := sb.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if status.Code != 0 {
		t.Fatalf("exit code = %d, want 0", status.Code)
	}
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("destroy after wait: %v", err)
	}
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("second destroy after wait: %v", err)
	}
}

// TestSandboxLiveDestroyBeforeStart verifies Destroy before Start is
// a no-op that does not latch: a later Start still launches, and a
// later Destroy still kills.
func TestSandboxLiveDestroyBeforeStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)
	sb, err := sandbox.New(sandbox.Spec{Exec: "/payload", Args: []string{"sleep"}, Root: root, Network: true})
	if err != nil {
		t.Fatal(err)
	}
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("destroy before start: %v", err)
	}
	err = sb.Start(ctx)
	if err != nil {
		t.Fatalf("start after destroy: %v", err)
	}
	err = sb.Destroy()
	if err != nil {
		t.Fatalf("destroy after start: %v", err)
	}
	status, err := sb.Wait()
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !status.Signaled || status.Code != 128+int(syscall.SIGKILL) {
		t.Fatalf("status = %+v, want signaled SIGKILL", status)
	}
}

// sandboxWaitResult carries one background Wait outcome.
type sandboxWaitResult struct {
	status sandbox.ExitStatus
	err    error
}

// waitInBackground starts sb.Wait on its own goroutine.
func waitInBackground(sb sandbox.Sandbox) chan sandboxWaitResult {
	ch := make(chan sandboxWaitResult, 1)
	go func() {
		status, err := sb.Wait()
		ch <- sandboxWaitResult{status: status, err: err}
	}()
	return ch
}

// requireWaitPending fails when the background Wait returns within d.
func requireWaitPending(t *testing.T, ch chan sandboxWaitResult, d time.Duration, iter int) {
	t.Helper()
	select {
	case res := <-ch:
		t.Fatalf("iteration %d: payload died after context cancel: %+v err=%v", iter, res.status, res.err)
	case <-time.After(d):
	}
}

// requireKilledWait fails unless the background Wait reports SIGKILL.
func requireKilledWait(t *testing.T, ch chan sandboxWaitResult, iter int) {
	t.Helper()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("iteration %d: wait: %v", iter, res.err)
		}
		if !res.status.Signaled || res.status.Code != 128+int(syscall.SIGKILL) {
			t.Fatalf("iteration %d: status = %+v, want signaled SIGKILL", iter, res.status)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("iteration %d: wait did not return after destroy", iter)
	}
}

// TestSandboxLiveCancelAfterStartKeepsPayload verifies cancelling the
// Start context after a successful Start never kills the running
// payload: the launch watcher must observe the launched flag, not
// race the stopWatch close. Repeated because the failure was a race.
func TestSandboxLiveCancelAfterStartKeepsPayload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)

	for i := range 5 {
		startCtx, startCancel := context.WithCancel(context.Background())
		sb := startSleepPayload(t, startCtx, root)
		startCancel()
		waitCh := waitInBackground(sb)
		requireWaitPending(t, waitCh, 250*time.Millisecond, i)
		err := sb.Destroy()
		if err != nil {
			t.Fatalf("iteration %d: destroy: %v", i, err)
		}
		requireKilledWait(t, waitCh, i)
	}
}

// TestSandboxLiveLargeConfig verifies a launch near the adapter's
// argv/env caps still execs: the init fd sweep must not close the
// Go runtime fds the exec path itself allocates through.
func TestSandboxLiveLargeConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	requireSandboxHost(t, ctx)
	root := makeRootfs(t, buildPayload(t, ctx), nil)

	args := make([]string, 0, 201)
	args = append(args, "interp")
	for range 200 {
		args = append(args, strings.Repeat("a", 1000))
	}
	env := make([]string, 0, 100)
	for i := range 100 {
		env = append(env, "K"+strconv.Itoa(i)+"="+strings.Repeat("v", 4000))
	}
	out, status := runPayload(t, ctx, sandbox.Spec{
		Exec: "/payload", Args: args, Env: env, Root: root, Network: true,
	})
	if status.Code != 0 {
		t.Fatalf("large-config payload exit %d, output head:\n%.500s", status.Code, out)
	}
	if !strings.Contains(out, "interp-args=/payload interp") {
		t.Fatalf("unexpected output head:\n%.500s", out)
	}
}
