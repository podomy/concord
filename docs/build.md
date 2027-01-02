# Build

Concord is built from source with Go; no binaries are shipped, because each node needs a binary matching its own architecture and Linux kernel requirements.

## Prerequisites

- Go 1.26.3 or later.
- CGO off (pure Go, no C toolchain).

## Step 0: Get the source

Clone the repository and move into its root:

```sh
git clone "<repo-url>"
cd "<repo>"
```

## Build commands

From a checkout in the repository root:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o concord ./cmd/concord
```

`-trimpath` strips build paths from the binary, and `-ldflags="-s -w"` strips symbol and debug info.

For another target, set `GOOS` (the target operating system),
`GOARCH` (the target CPU architecture), and, for 32-bit ARM,
`GOARM` (the target ARM version) for that target. For example, for
Linux on arm64:

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o concord ./cmd/concord
```

| Target | GOOS | GOARCH | GOARM |
| --- | --- | --- | --- |
| Linux on amd64 | linux | amd64 | |
| Linux on arm64 | linux | arm64 | |
| Linux on armv7 | linux | arm | 7 |
| Linux on armv6 | linux | arm | 6 |
| Linux on riscv64 | linux | riscv64 | |

These match the supported architectures in the Prerequisites in
docs/deployment.md.

Success check: `ls -l concord` shows the built binary.

## Install

Place the resulting binary at `/usr/local/bin/concord`. On the build host:

```sh
install -m755 concord /usr/local/bin/concord
```

If `GOOS`/`GOARCH` differ from the build host, transfer the binary to the target node first (for example with `scp`), then install it there at the same path with the same command, or copy it into place and make it executable with `chmod 755`.

The systemd unit in docs/deployment.md hardcodes
`ExecStart=/usr/local/bin/concord`, so the binary must be at that path.
Then continue with the systemd setup in docs/deployment.md.
