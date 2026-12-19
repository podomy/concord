# Concord project instructions

## Go style

- Error handling (non-test code): explicit `err :=` / `err =` assignments followed by `if err != nil { return ... }`. Do not use the inline `if err := foo(); err != nil {` style. In `_test.go` files, inline init is permitted; the AST ratchet in `check/` enforces this rule in non-test code only.
- Wrap errors from external packages with `fmt.Errorf("context: %w", err)` for `wrapcheck` compliance.
- Add a concise doc comment on every function, exported and unexported (non-test code). In `_test.go` files, doc comments on tests and test helpers are encouraged but not required.
- Verify APIs before writing code that uses an external package: read `go doc` or the library source to confirm types, function signatures, and behavior. Do not write code based on memory or assumptions.

## Commits and gates

- Follow the `COMMITS` file for commit message format.
- Run `go run ./check/` before committing. It runs tidy, format, lint, the non-test inline-if ratchet, and the full test suite, and fails fast upfront on unstaged or untracked changes (porcelain check), so stage everything before the first commit attempt; formatter changes are caught by the end status-snapshot compare (the `git diff` shown there is display-only diagnostics). On a hook failure: fix, restage, recommit. Never recommit unchanged to probe.
- Fetch before pushing. Origin regularly gains CI badge bot commits (`chore(ci): update CI status badge`) after successful CI; fetch first and rebase onto them, never force-push.
- Testing split: unit-test error paths, integration-test happy paths. On a test failure, rerun only the failing package first; run the full suite once per batch, not per edit.
- Concord, weld, and resonance share one Go version. Check a dependency's `go` directive before building, and never set `GOTOOLCHAIN=local` in a Dockerfile unless the base image Go is at least every module's version in the build.
- Live and full checks in this repo may need root; see `docs/deployment.md` for the daemon prerequisites. Permission-denied errors under leftover `/tmp` soak or test directories are stale state to clean up, not code bugs to chase.
- CI pins golangci-lint v2.14.0 (`.github/workflows/ci.yml`). If the local binary differs, check findings with the pinned version, because newer linters add checks the local one misses.
- Changes touching concurrency must pass `go test -race` for the touched packages, not only the plain suite. A plain green run does not clear a race.
