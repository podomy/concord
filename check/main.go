// Copyright (C) 2027 Forge Universal LLC.
// SPDX-License-Identifier: BUSL-1.1

// Command check runs the pre-commit verification: tidy, format, lint, test,
// the non-test inline-if ratchet, and checks that the formatters left the
// working tree unchanged. With -ratchet it runs only the ratchet, for CI
// steps that spell the rest of the gate out without staged-tree semantics.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// lintVersionPinned is the golangci-lint version CI pins (.github/workflows/ci.yml)
// and CONTRIBUTING requires. Local runs warn on a mismatch instead of failing so
// an older local binary (for example 2.12.2) does not block development, while
// still making clear that local results may differ from CI.
const lintVersionPinned = "v2.14.0"

// checkTimeout bounds the whole gate. 30 minutes covers the full test suite plus
// lint on slow edge hardware without letting a hung command block a commit forever.
const checkTimeout = 30 * time.Minute

// inlineIfReportLimit bounds how many ratchet hits the failure message lists;
// the message always carries the total count.
const inlineIfReportLimit = 50

// step is one command in the gate, with the label used in failure messages.
type step struct {
	name string
	args []string
}

// steps returns the gate commands in run order.
func steps() []step {
	return []step{
		{name: "go mod tidy", args: []string{"go", "mod", "tidy"}},
		{name: "golangci-lint fmt", args: []string{"golangci-lint", "fmt", "./..."}},
		{name: "golangci-lint header fix", args: []string{"golangci-lint", "run", "--fix", "--enable-only=goheader", "--issues-exit-code=0", "./..."}},
		{name: "golangci-lint", args: []string{"golangci-lint", "run", "./..."}},
		{name: "go test", args: []string{"go", "test", "./..."}},
	}
}

// validateCommand reports an error when arg has no command at all, so callers
// fail with a clear message instead of panicking on arg[0].
func validateCommand(arg []string) error {
	if len(arg) == 0 {
		return errors.New("no command given") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return nil
}

// command builds the exec.Cmd for arg and fails fast on an empty arg.
// The environment pins CONCORD_CONFIG_DIR empty so a developer's
// ambient demo export cannot redirect config paths inside tests
// that set XDG_CONFIG_HOME (empty counts as unset in configdir).
func command(ctx context.Context, name string, arg ...string) *exec.Cmd {
	err := validateCommand(arg)
	if err != nil {
		log.Fatalf("%s: %v", name, err)
	}
	// #nosec G204 - check runs fixed commands from the repo, not user input.
	cmd := exec.CommandContext(ctx, arg[0], arg[1:]...)
	cmd.Env = append(os.Environ(), "CONCORD_CONFIG_DIR=")
	return cmd
}

// run executes arg with stdout and stderr attached, failing the gate on error.
func run(ctx context.Context, name string, arg ...string) {
	cmd := command(ctx, name, arg...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil {
		log.Fatalf("%s: %v", name, err)
	}
}

// output executes arg and returns its stdout, failing the gate on error.
// Stderr passes through so failure detail stays visible.
func output(ctx context.Context, name string, arg ...string) string {
	cmd := command(ctx, name, arg...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil {
		log.Fatalf("%s: %v", name, err)
	}
	return buf.String()
}

// dirtyLines returns the porcelain lines that carry unstaged or untracked
// changes. Porcelain v1 puts the index status in column 1 and the worktree
// status in column 2; "??" is untracked. Staged-only lines (blank column 2)
// are clean, which keeps the stage-everything-before-committing workflow working.
func dirtyLines(status string) []string {
	var dirty []string
	for line := range strings.SplitSeq(status, "\n") {
		if len(line) < 2 {
			continue
		}
		if line[:2] == "??" || line[1] != ' ' {
			dirty = append(dirty, line)
		}
	}
	return dirty
}

// warnLintVersion prints a loud warning when the local golangci-lint version
// differs from the pinned CI version. It never fails the gate.
func warnLintVersion(ctx context.Context) {
	cmd := exec.CommandContext(ctx, "golangci-lint", "--version")
	out, err := cmd.Output()
	if err != nil {
		log.Printf("warning: cannot determine golangci-lint version (%v); CI pins %s", err, lintVersionPinned)
		return
	}
	// Version output reads "golangci-lint has version 2.14.0 built with ..." (no leading v).
	if !strings.Contains(string(out), strings.TrimPrefix(lintVersionPinned, "v")) {
		log.Printf("warning: golangci-lint %s does not match pinned %s (CI); local results may differ from CI", strings.TrimSpace(string(out)), lintVersionPinned)
	}
}

// shouldSkipDir reports whether a directory is outside the ratchet scope:
// dot-prefixed directories (.git, .history, tool state) and vendor.
func shouldSkipDir(name string) bool {
	if name == "vendor" {
		return true
	}
	return strings.HasPrefix(name, ".")
}

// isRatchetTarget reports whether a file name is in ratchet scope: Go source
// outside tests. _test.go files are exempt from the inline-init ban.
func isRatchetTarget(name string) bool {
	if !strings.HasSuffix(name, ".go") {
		return false
	}
	return !strings.HasSuffix(name, "_test.go")
}

// inlineIfsInFile parses path and returns a "file:line" entry for every if
// statement carrying an init statement, including else-if chains.
func inlineIfsInFile(path string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var hits []string
	ast.Inspect(file, func(node ast.Node) bool {
		stmt, ok := node.(*ast.IfStmt)
		if !ok {
			return true
		}
		if stmt.Init == nil {
			return true
		}
		pos := fset.Position(stmt.Pos())
		hits = append(hits, fmt.Sprintf("%s:%d", path, pos.Line))
		return true
	})
	return hits, nil
}

// findInlineIfs walks root and returns "file:line" entries for every inline
// if-init in non-test Go code under root. Dot-prefixed directories and vendor
// are skipped, as are _test.go files. Walk order is lexical, so hits are sorted.
func findInlineIfs(root string) ([]string, error) {
	var hits []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk %s: %w", path, walkErr)
		}
		if entry.IsDir() {
			if path != root && shouldSkipDir(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isRatchetTarget(entry.Name()) {
			return nil
		}
		found, err := inlineIfsInFile(path)
		if err != nil {
			return err
		}
		hits = append(hits, found...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("find inline ifs under %s: %w", root, err)
	}
	return hits, nil
}

// inlineIfReport formats ratchet hits: up to inlineIfReportLimit entries
// plus the total count, with a trailing remainder line when truncated.
// It returns an empty string for no hits.
func inlineIfReport(hits []string) string {
	if len(hits) == 0 {
		return ""
	}
	shown := hits
	if len(shown) > inlineIfReportLimit {
		shown = shown[:inlineIfReportLimit]
	}
	msg := fmt.Sprintf("inline if-init in non-test code (%d found); assign before the if instead:\n%s", len(hits), strings.Join(shown, "\n"))
	if len(hits) > len(shown) {
		msg += fmt.Sprintf("\n... and %d more", len(hits)-len(shown))
	}

	return msg
}

// runRatchetCheck is the AST ratchet for the non-test inline-init ban
// under root: it fails fast, listing up to inlineIfReportLimit hits
// plus the total count.
func runRatchetCheck(root string) error {
	hits, err := findInlineIfs(root)
	if err != nil {
		return fmt.Errorf("inline if check: %w", err)
	}
	if len(hits) == 0 {
		return nil
	}

	return errors.New(inlineIfReport(hits)) //nolint:wrapcheck // assembled report, no wrap target
}

// ratchetOnly reports whether args select ratchet-only mode.
//
// No arguments select the full gate, a sole -ratchet selects only the
// ratchet, and anything else is a usage error.
func ratchetOnly(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if len(args) == 1 && args[0] == "-ratchet" {
		return true, nil
	}

	return false, fmt.Errorf("usage: check [-ratchet]: unknown arguments %q", strings.Join(args, " "))
}

// runGate runs the gate body and reports gate failures as errors. Command
// failures inside still exit via run/output, which carry no deferred cleanup.
func runGate() error {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()

	warnLintVersion(ctx)

	before := output(ctx, "git status --porcelain --untracked-files=all", "git", "status", "--porcelain", "--untracked-files=all")
	dirty := dirtyLines(before)
	if len(dirty) > 0 {
		return fmt.Errorf("unstaged or untracked changes present; stage or stash them before running check:\n%s", before)
	}

	err := runRatchetCheck(".")
	if err != nil {
		return err
	}

	for _, st := range steps() {
		run(ctx, st.name, st.args...)
	}

	after := output(ctx, "git status --porcelain --untracked-files=all", "git", "status", "--porcelain", "--untracked-files=all")
	if after != before {
		log.Printf("formatters changed the working tree:\nbefore:\n%s\nafter:\n%s", before, after)
		run(ctx, "git diff", "git", "diff")
		return errors.New("git status changed during check (see diff above); review, stage, and rerun") //nolint:wrapcheck // plain sentinel, no wrap target
	}
	return nil
}

// main runs the gate: with -ratchet it runs only the inline-if
// ratchet and exits 1 on hits (unknown arguments exit 2), with no git
// or format steps. Without arguments it fails fast on unstaged or
// untracked changes, runs every step, then fails if the formatters
// changed the status snapshot (which also catches untracked files
// that plain git diff would miss).
func main() {
	only, err := ratchetOnly(os.Args[1:])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%v\n", err) //nolint:errcheck // usage output before exit
		os.Exit(2)
	}
	if only {
		err = runRatchetCheck(".")
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "%v\n", err) //nolint:errcheck // ratchet report before exit
			os.Exit(1)
		}

		return
	}
	err = runGate()
	if err != nil {
		log.Fatal(err)
	}
}
