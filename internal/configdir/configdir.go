// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Package configdir resolves the Concord configuration root
// directory (the directory holding certs/, memberservice/,
// concord.sock, journal, state dirs, and similar material).
//
// Resolution precedence, highest first:
//
//  1. Explicit override via Set (--config-dir daemon flag).
//     An explicitly empty override means the default root,
//     ignoring env and .env -- the escape hatch from a
//     questionable .env.
//  2. CONCORD_CONFIG_DIR environment variable (empty counts
//     as unset).
//  3. CONCORD_CONFIG_DIR from a cwd .env file, loaded by
//     LoadDotEnv into private state (never exported into the
//     process environment, so it cannot leak to workloads).
//  4. Default: os.UserConfigDir()/concord
//     (~/.config/concord, or $XDG_CONFIG_HOME/concord).
//
// Relative values from every source resolve against the
// working directory at Dir call time.
package configdir

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
)

// EnvVar is the environment variable that overrides the
// config root directory.
const EnvVar = "CONCORD_CONFIG_DIR"

var (
	overrideSet atomic.Bool
	overrideDir atomic.Value // string
	dotEnvDir   atomic.Value // string
)

// Set records an explicit config-dir override (the daemon's
// --config-dir flag). The value is stored raw and resolved
// against the working directory by Dir. An empty value marks
// the override set-to-default: Dir then returns the default
// root, ignoring env and .env.
func Set(dir string) {
	overrideDir.Store(dir)
	overrideSet.Store(true)
}

// Clear removes any explicit override, restoring env/.env/
// default resolution. Intended for tests.
func Clear() {
	overrideDir.Store("")
	overrideSet.Store(false)
	dotEnvDir.Store("")
}

func storedValue(v *atomic.Value) string {
	s, ok := v.Load().(string)
	if !ok {
		return ""
	}
	return s
}

func defaultDir() (string, error) {
	userDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("get user config dir: %w", err)
	}
	return filepath.Join(userDir, "concord"), nil
}

func absDir(value string) (string, error) {
	abs, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve config dir %q: %w", value, err)
	}
	return abs, nil
}

// Dir returns the resolved Concord config root directory. It
// does not create the directory; callers keep their existing
// MkdirAll behavior for the subdirectories they own.
func Dir() (string, error) {
	if overrideSet.Load() {
		v := storedValue(&overrideDir)
		if v == "" {
			return defaultDir()
		}
		return absDir(v)
	}
	v := os.Getenv(EnvVar)
	if v != "" {
		return absDir(v)
	}
	v = storedValue(&dotEnvDir)
	if v != "" {
		return absDir(v)
	}
	return defaultDir()
}

// SocketPath returns the daemon IPC socket path: concord.sock
// under the resolved config root. Daemon and CLI both use this
// helper so they cannot disagree about the socket location.
func SocketPath() (string, error) {
	root, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "concord.sock"), nil
}

// LoadDotEnv reads a `.env` file in the working directory and,
// when CONCORD_CONFIG_DIR is not already set in the real
// environment, records the file's value as the below-env
// fallback. Only that one variable is honored; other lines
// are ignored, and the process environment is not mutated.
// This lets a self-contained demo folder carry its config-root
// pointer in a plain text file that both the daemon and CLI
// binaries pick up when run from that folder (sudo preserves
// the working directory, so `sudo ./concord` in the folder
// works too when the .env meets the root-ownership rule
// below). A missing .env is a no-op; a present but
// unreadable, non-regular, oversized, or (under root)
// untrusted .env is an error, never a silent fallback.
//
// When running as root, the .env file must be root-owned and
// not group/world-writable; otherwise LoadDotEnv refuses it,
// so an untrusted cwd cannot redirect a privileged daemon's
// trust root. Callers that accept an explicit --config-dir
// flag should skip LoadDotEnv entirely in that case, so the
// flag remains an escape hatch from a questionable .env.
func LoadDotEnv() error {
	dotEnvDir.Store("")
	if os.Getenv(EnvVar) != "" {
		return nil
	}
	data, err := readDotEnvFile()
	if err != nil {
		return err
	}
	if data == nil {
		return nil
	}
	value, err := parseDotEnvConfigDir(string(data))
	if err != nil {
		return err
	}
	if value != "" {
		if hasControlByte(value) {
			return fmt.Errorf("%s value carries control bytes: %q", EnvVar, value)
		}
		dotEnvDir.Store(value)
	}
	return nil
}

// maxDotEnvBytes caps .env ingestion; a config pointer never
// needs anywhere near this much.
const maxDotEnvBytes = 64 * 1024

// readDotEnvFile opens .env once (no following symlinks),
// fstats the open handle for ownership/regularity checks, and
// reads up to the cap. Returns (nil, nil) when .env is absent.
func readDotEnvFile() ([]byte, error) {
	f, err := os.OpenFile(".env", os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open .env: %w", err)
	}
	defer f.Close() //nolint:errcheck // read already decided the outcome
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat .env: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf(".env is not a regular file") //nolint:perfsprint // plain error, no wrap target
	}
	if info.Size() > maxDotEnvBytes {
		return nil, fmt.Errorf(".env is %d bytes, over the %d-byte cap", info.Size(), maxDotEnvBytes)
	}
	err = checkDotEnvOwnership(info)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxDotEnvBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read .env: %w", err)
	}
	if len(data) > maxDotEnvBytes {
		return nil, fmt.Errorf(".env is over the %d-byte cap", maxDotEnvBytes)
	}
	return data, nil
}

func checkDotEnvOwnership(info fs.FileInfo) error {
	return checkDotEnvOwnershipFor(info, os.Geteuid())
}

// checkDotEnvOwnershipFor applies the privileged-startup rule
// for a given euid: root requires a root-owned, not
// group/world-writable .env; non-root imposes no constraint
// beyond the caller's own filesystem permissions.
func checkDotEnvOwnershipFor(info fs.FileInfo, euid int) error {
	if euid != 0 {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fmt.Errorf("refusing .env not owned by root for privileged startup") //nolint:perfsprint // plain error, no wrap target
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing group/world-writable .env for privileged startup") //nolint:perfsprint // plain error, no wrap target
	}
	return nil
}

func hasControlByte(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// parseDotEnvConfigDir extracts the first non-empty
// CONCORD_CONFIG_DIR value from .env content. An optional
// `export` prefix (space or tab separated) is accepted.
func parseDotEnvConfigDir(content string) (string, error) {
	content = strings.TrimPrefix(content, "\ufeff")
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(stripDotEnvExportPrefix(line))
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != EnvVar {
			continue
		}
		value, err := parseDotEnvValue(strings.TrimSpace(value))
		if err != nil {
			return "", err
		}
		if value != "" {
			return value, nil
		}
	}
	return "", nil
}

func stripDotEnvExportPrefix(line string) string {
	if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
		return strings.TrimSpace(line[len("export"):])
	}
	return line
}

// parseDotEnvValue decodes one .env value. Double-quoted
// values honor backslash escapes for quote and backslash and
// must terminate; anything after the closing quote must be
// blank or a comment. Single-quoted values are literal (no
// escapes). Unquoted values lose any trailing comment
// introduced by whitespace followed by `#`.
func parseDotEnvValue(value string) (string, error) {
	if value == "" || strings.HasPrefix(value, "#") {
		return "", nil
	}
	switch value[0] {
	case '"':
		return parseDotEnvDoubleQuoted(value)
	case '\'':
		return parseDotEnvSingleQuoted(value)
	}
	idx := dotEnvCommentIndex(value)
	if idx >= 0 {
		value = strings.TrimSpace(value[:idx])
	}
	return value, nil
}

func dotEnvCommentIndex(value string) int {
	for i := 0; i+1 < len(value); i++ {
		if (value[i] == ' ' || value[i] == '\t') && value[i+1] == '#' {
			return i
		}
	}
	return -1
}

func parseDotEnvDoubleQuoted(value string) (string, error) {
	var b strings.Builder
	for i := 1; i < len(value); i++ {
		switch value[i] {
		case '\\':
			if i+1 >= len(value) {
				return "", fmt.Errorf("unterminated quoted .env value %q", value)
			}
			next := value[i+1]
			if next == '"' || next == '\\' {
				b.WriteByte(next) //nolint:errcheck // strings.Builder writes never fail
				i++
				continue
			}
			b.WriteByte('\\') //nolint:errcheck // strings.Builder writes never fail
		case '"':
			rest := strings.TrimSpace(value[i+1:])
			if rest != "" && !strings.HasPrefix(rest, "#") {
				return "", fmt.Errorf("unexpected trailing characters in quoted .env value %q", value)
			}
			return b.String(), nil
		default:
			b.WriteByte(value[i]) //nolint:errcheck // strings.Builder writes never fail
		}
	}
	return "", fmt.Errorf("unterminated quoted .env value %q", value)
}

func parseDotEnvSingleQuoted(value string) (string, error) {
	idx := strings.IndexByte(value[1:], '\'')
	if idx < 0 {
		return "", fmt.Errorf("unterminated quoted .env value %q", value)
	}
	rest := strings.TrimSpace(value[1+idx+1:])
	if rest != "" && !strings.HasPrefix(rest, "#") {
		return "", fmt.Errorf("unexpected trailing characters in quoted .env value %q", value)
	}
	return value[1 : 1+idx], nil
}
