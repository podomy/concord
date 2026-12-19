# Concord project instructions

## Go style

- Error handling: explicit `err :=` / `err =` assignments followed by `if err != nil { return ... }`. Do not use the inline `if err := foo(); err != nil {` style.
- Wrap errors from external packages with `fmt.Errorf("context: %w", err)` for `wrapcheck` compliance.
- Add a concise doc comment on every function, exported and unexported.
- Verify APIs before writing code that uses an external package: read `go doc` or the library source to confirm types, function signatures, and behavior. Do not write code based on memory or assumptions.

## Commits and gates

- Follow the `COMMITS` file for commit message format.
- Run `go run ./check/` before committing. It runs tidy, format, lint, and the full test suite, and fails on unstaged changes, so stage first or expect its final `git diff --exit-code` step to report the unstaged remainder.
- CI pins golangci-lint v2.14.0 (`.github/workflows/ci.yml`). If the local binary differs, check findings with the pinned version, because newer linters add checks the local one misses.
- Changes touching concurrency must pass `go test -race` for the touched packages, not only the plain suite. A plain green run does not clear a race.
