# Build

Concord is built from source with Go. No binaries are shipped.

Prerequisites: Go 1.26.3 or later, CGO off (pure Go, no C toolchain).

From a checkout:

  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o concord ./cmd/concord

For another target:

  GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o concord ./cmd/concord

Place the resulting binary on PATH, for example /usr/local/bin/concord,
then continue with the systemd setup in docs/deployment.md.
