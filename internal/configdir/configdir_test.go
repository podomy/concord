// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

package configdir

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func clearOverride(t *testing.T) {
	t.Helper()
	Clear()
	t.Cleanup(Clear)
}

func mustLoadDotEnv(t *testing.T) {
	t.Helper()
	err := LoadDotEnv()
	if err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
}

func TestDirDefaultUsesUserConfigDir(t *testing.T) {
	clearOverride(t)
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv(EnvVar, "")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	want := filepath.Join(home, "concord")
	if got != want {
		t.Fatalf("Dir = %q, want %q", got, want)
	}
}

func TestDirEnvOverride(t *testing.T) {
	clearOverride(t)
	t.Setenv(EnvVar, "/abs/custom")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != "/abs/custom" {
		t.Fatalf("Dir = %q, want env override", got)
	}
}

func TestDirEnvRelativeResolvesAgainstCwd(t *testing.T) {
	clearOverride(t)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(EnvVar, "rel/sub")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	want := filepath.Join(dir, "rel/sub")
	if got != want {
		t.Fatalf("Dir = %q, want %q", got, want)
	}
}

func TestDirFlagOverrideBeatsEnv(t *testing.T) {
	clearOverride(t)
	t.Setenv(EnvVar, "/from/env")
	Set("/from/flag")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != "/from/flag" {
		t.Fatalf("Dir = %q, want flag override over env", got)
	}
	// Clearing the override falls back to the env value.
	Clear()
	got, err = Dir()
	if err != nil {
		t.Fatalf("Dir after clear: %v", err)
	}
	if got != "/from/env" {
		t.Fatalf("Dir after clear = %q, want env fallback", got)
	}
}

func TestLoadDotEnv(t *testing.T) {
	clearOverride(t)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(EnvVar, "")
	content := "# demo config\nOTHER=ignored\nCONCORD_CONFIG_DIR=./demo-config/concord\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	mustLoadDotEnv(t)
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	want := filepath.Join(dir, "demo-config/concord")
	if got != want {
		t.Fatalf("Dir = %q, want %q from .env", got, want)
	}
}

func TestLoadDotEnvRealEnvWins(t *testing.T) {
	clearOverride(t)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(EnvVar, "/real/env")
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("CONCORD_CONFIG_DIR=./from-dotenv/concord\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	mustLoadDotEnv(t)
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != "/real/env" {
		t.Fatalf("Dir = %q, want real env to win over .env", got)
	}
}

// A set CONCORD_CONFIG_DIR short-circuits .env loading
// entirely: even a broken .env (here a directory) is ignored.
func TestLoadDotEnvEnvSetSkipsBadDotEnv(t *testing.T) {
	clearOverride(t)
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv(EnvVar, "/real/env")
	if err := os.Mkdir(filepath.Join(dir, ".env"), 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	mustLoadDotEnv(t)
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != "/real/env" {
		t.Fatalf("Dir = %q, want real env with bad .env ignored", got)
	}
}

func TestSocketPathUsesResolvedRoot(t *testing.T) {
	clearOverride(t)
	root := t.TempDir()
	t.Setenv(EnvVar, root)
	got, err := SocketPath()
	if err != nil {
		t.Fatalf("SocketPath: %v", err)
	}
	want := filepath.Join(root, "concord.sock")
	if got != want {
		t.Fatalf("SocketPath = %q, want %q", got, want)
	}
}

func TestLoadDotEnvMissingFileIsNoop(t *testing.T) {
	clearOverride(t)
	t.Chdir(t.TempDir())
	t.Setenv(EnvVar, "")
	mustLoadDotEnv(t)
	if v := os.Getenv(EnvVar); v != "" {
		t.Fatalf("env = %q, want unset after missing .env", v)
	}
}

func TestDirExplicitEmptyOverrideMeansDefault(t *testing.T) {
	clearOverride(t)
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv(EnvVar, "/from/env")
	Set("")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	want := filepath.Join(home, "concord")
	if got != want {
		t.Fatalf("Dir = %q, want default %q (explicit empty ignores env)", got, want)
	}
}

func TestDirDefaultErrorWhenNoHome(t *testing.T) {
	clearOverride(t)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv(EnvVar, "")
	if _, err := Dir(); err == nil {
		t.Fatal("Dir with no XDG/HOME accepted, want UserConfigDir error")
	}
}

func TestLoadDotEnvParserEdges(t *testing.T) {
	clearOverride(t)
	cases := map[string]string{
		"export prefix":    "export CONCORD_CONFIG_DIR=/exp/path\n",
		"inline comment":   "CONCORD_CONFIG_DIR=/inline/path # demo\n",
		"quoted comment":   "CONCORD_CONFIG_DIR=\"/quoted/path\" # demo\n",
		"single quoted":    "CONCORD_CONFIG_DIR='/sq/path'\n",
		"crlf":             "CONCORD_CONFIG_DIR=/crlf/path\r\n",
		"spaces":           "  CONCORD_CONFIG_DIR = /spaced/path  \n",
		"duplicate first":  "CONCORD_CONFIG_DIR=/first\nCONCORD_CONFIG_DIR=/second\n",
		"bom":              "\ufeffCONCORD_CONFIG_DIR=/bom/path\n",
		"hash in value":    "CONCORD_CONFIG_DIR=/hash#tag/path\n",
		"equals in value":  "CONCORD_CONFIG_DIR=/a=b/path\n",
		"empty first dup":  "CONCORD_CONFIG_DIR=\nCONCORD_CONFIG_DIR=/second\n",
		"export tab":       "export\tCONCORD_CONFIG_DIR=/tab/path\n",
		"tab comment":      "CONCORD_CONFIG_DIR=/tabc/path\t# demo\n",
		"comment only val": "CONCORD_CONFIG_DIR= # comment\nCONCORD_CONFIG_DIR=/second\n",
		"escaped quote":    "CONCORD_CONFIG_DIR=\"/a\\\"b/path\"\n",
	}
	want := map[string]string{
		"export prefix":    "/exp/path",
		"inline comment":   "/inline/path",
		"quoted comment":   "/quoted/path",
		"single quoted":    "/sq/path",
		"crlf":             "/crlf/path",
		"spaces":           "/spaced/path",
		"duplicate first":  "/first",
		"bom":              "/bom/path",
		"hash in value":    "/hash#tag/path",
		"equals in value":  "/a=b/path",
		"empty first dup":  "/second",
		"export tab":       "/tab/path",
		"tab comment":      "/tabc/path",
		"comment only val": "/second",
		"escaped quote":    "/a\"b/path",
	}
	for name, content := range cases {
		dir := t.TempDir()
		t.Chdir(dir)
		t.Setenv(EnvVar, "")
		Clear()
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
			t.Fatalf("%s: write .env: %v", name, err)
		}
		mustLoadDotEnv(t)
		// The .env value is stored privately, never exported
		// into the process environment (no leak to workloads).
		if v := os.Getenv(EnvVar); v != "" {
			t.Errorf("%s: LoadDotEnv mutated process env to %q", name, v)
		}
		got, err := Dir()
		if err != nil {
			t.Errorf("%s: Dir: %v", name, err)
			continue
		}
		if got != want[name] {
			t.Errorf("%s: Dir = %q, want %q", name, got, want[name])
		}
	}
}

type fakeFileInfo struct {
	mode fs.FileMode
	sys  any
}

func (f fakeFileInfo) Name() string       { return ".env" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return f.sys }

func TestCheckDotEnvOwnershipFor(t *testing.T) {
	// Non-parallel not required (no shared state), but keep the
	// global override state untouched by using the For variant.
	rootOK := fakeFileInfo{mode: 0o600, sys: &syscall.Stat_t{Uid: 0}}
	if err := checkDotEnvOwnershipFor(rootOK, 0); err != nil {
		t.Fatalf("root-owned 0600 under euid 0 rejected: %v", err)
	}
	for name, tc := range map[string]struct {
		info fakeFileInfo
		euid int
	}{
		"non-root owned file under root": {fakeFileInfo{mode: 0o600, sys: &syscall.Stat_t{Uid: 1000}}, 0},
		"group writable under root":      {fakeFileInfo{mode: 0o664, sys: &syscall.Stat_t{Uid: 0}}, 0},
		"world writable under root":      {fakeFileInfo{mode: 0o666, sys: &syscall.Stat_t{Uid: 0}}, 0},
		"no stat_t under root":           {fakeFileInfo{mode: 0o600, sys: nil}, 0},
	} {
		if err := checkDotEnvOwnershipFor(tc.info, tc.euid); err == nil {
			t.Errorf("%s accepted, want refusal", name)
		}
	}
	// Non-root euid imposes no ownership constraint.
	if err := checkDotEnvOwnershipFor(fakeFileInfo{mode: 0o666, sys: &syscall.Stat_t{Uid: 1000}}, 1000); err != nil {
		t.Fatalf("non-root euid rejected own file: %v", err)
	}
}

func TestExplicitEmptyIgnoresDotEnv(t *testing.T) {
	clearOverride(t)
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv(EnvVar, "")
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("CONCORD_CONFIG_DIR=./demo-concord\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	mustLoadDotEnv(t)
	// Without the explicit override the .env path wins over default.
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if want := filepath.Join(dir, "demo-concord"); got != want {
		t.Fatalf("Dir from .env = %q, want %q", got, want)
	}
	// Explicit empty (--config-dir "") forces the default instead.
	Set("")
	got, err = Dir()
	if err != nil {
		t.Fatalf("Dir explicit empty: %v", err)
	}
	if want := filepath.Join(home, "concord"); got != want {
		t.Fatalf("Dir explicit empty = %q, want default %q", got, want)
	}
}

func TestClearClearsDotEnv(t *testing.T) {
	clearOverride(t)
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv(EnvVar, "")
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("CONCORD_CONFIG_DIR=./demo-concord\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	mustLoadDotEnv(t)
	Clear()
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir after Clear: %v", err)
	}
	if want := filepath.Join(home, "concord"); got != want {
		t.Fatalf("Dir after Clear = %q, want default %q (dotenv cleared)", got, want)
	}
	// Reload after removing the file value does not resurrect it.
	if err := os.Remove(filepath.Join(dir, ".env")); err != nil {
		t.Fatalf("remove .env: %v", err)
	}
	mustLoadDotEnv(t)
	got, err = Dir()
	if err != nil {
		t.Fatalf("Dir after reload: %v", err)
	}
	if got != filepath.Join(home, "concord") {
		t.Fatalf("Dir after reload = %q, want default", got)
	}
}

func TestRelativeFlagResolvesAtDirCallTime(t *testing.T) {
	clearOverride(t)
	t.Setenv(EnvVar, "")
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	t.Chdir(dir1)
	Set("relflag")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if want := filepath.Join(dir1, "relflag"); got != want {
		t.Fatalf("Dir in dir1 = %q, want %q", got, want)
	}
	t.Chdir(dir2)
	got, err = Dir()
	if err != nil {
		t.Fatalf("Dir after chdir: %v", err)
	}
	if want := filepath.Join(dir2, "relflag"); got != want {
		t.Fatalf("Dir in dir2 = %q, want %q (Dir-time resolution)", got, want)
	}
}

func TestLoadDotEnvErrors(t *testing.T) {
	clearOverride(t)
	t.Setenv(EnvVar, "")
	// Directory named .env.
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir(filepath.Join(dir, ".env"), 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	if err := LoadDotEnv(); err == nil {
		t.Fatal("directory .env accepted, want error")
	}
	// Oversize .env (sparse).
	bigDir := t.TempDir()
	t.Chdir(bigDir)
	f, err := os.Create(filepath.Join(bigDir, ".env")) //nolint:gosec // test fixture under TempDir
	if err != nil {
		t.Fatalf("create big .env: %v", err)
	}
	if err := f.Truncate(maxDotEnvBytes + 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatalf("close: %v", cerr)
	}
	if err := LoadDotEnv(); err == nil {
		t.Fatal("oversize .env accepted, want cap error")
	}
	// Mismatched quote is a parse error, not a silent path.
	mqDir := t.TempDir()
	t.Chdir(mqDir)
	if err := os.WriteFile(filepath.Join(mqDir, ".env"), []byte("CONCORD_CONFIG_DIR=\"/mismatched/path'\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := LoadDotEnv(); err == nil {
		t.Fatal("mismatched quote accepted, want parse error")
	}
	// Control bytes in the value are rejected at load.
	ctlDir := t.TempDir()
	t.Chdir(ctlDir)
	if err := os.WriteFile(filepath.Join(ctlDir, ".env"), []byte("CONCORD_CONFIG_DIR=/a\x01b\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := LoadDotEnv(); err == nil {
		t.Fatal("control-byte value accepted, want load error")
	}
}

func TestLoadDotEnvErrorsFileKinds(t *testing.T) {
	clearOverride(t)
	t.Setenv(EnvVar, "")

	// Trailing garbage after a quoted value is a parse error.
	tgDir := t.TempDir()
	t.Chdir(tgDir)
	if err := os.WriteFile(filepath.Join(tgDir, ".env"), []byte("CONCORD_CONFIG_DIR=\"/ok\"junk\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := LoadDotEnv(); err == nil {
		t.Fatal("trailing garbage after quote accepted, want parse error")
	}
	// A symlinked .env is refused (O_NOFOLLOW), never followed.
	slDir := t.TempDir()
	t.Chdir(slDir)
	target := filepath.Join(slDir, "target.env")
	if err := os.WriteFile(target, []byte("CONCORD_CONFIG_DIR=/from/target\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(slDir, ".env")); err != nil {
		t.Fatalf("symlink .env: %v", err)
	}
	if err := LoadDotEnv(); err == nil {
		t.Fatal("symlinked .env accepted, want ELOOP refusal")
	}
	// A FIFO .env is rejected without hanging.
	fifoDir := t.TempDir()
	t.Chdir(fifoDir)
	if err := syscall.Mkfifo(filepath.Join(fifoDir, ".env"), 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- LoadDotEnv() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO .env accepted, want not-regular-file error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadDotEnv(FIFO) did not return within 5s")
	}
}

func TestLoadDotEnvReloadClearsStale(t *testing.T) {
	clearOverride(t)
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv(EnvVar, "")
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("CONCORD_CONFIG_DIR=./first\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	mustLoadDotEnv(t)
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if want := filepath.Join(dir, "first"); got != want {
		t.Fatalf("Dir = %q, want %q", got, want)
	}
	// Remove the value and reload WITHOUT Clear(): the stale
	// stored value must not survive (entry-clear behavior).
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# no key\n"), 0o600); err != nil {
		t.Fatalf("rewrite .env: %v", err)
	}
	mustLoadDotEnv(t)
	got, err = Dir()
	if err != nil {
		t.Fatalf("Dir after reload: %v", err)
	}
	if want := filepath.Join(home, "concord"); got != want {
		t.Fatalf("Dir after reload = %q, want default %q", got, want)
	}
}
