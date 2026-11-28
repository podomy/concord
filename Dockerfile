# Concord daemon image.
#
# Build-only validation; the daemon runs on edge nodes and is deployed
# manually, never restarted from CI.
#
#   docker build -t ghcr.io/podomy/concord .
#
# CGO stays off: the tree has no cgo consumers since the libcontainer
# nsexec shim was deleted, so every target builds pure Go with no C
# toolchain. The builder stays Debian-based; the binary is static.

FROM golang:1.26-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Tests run as non-root, exactly like local dev: the root-gated
# network tests (internal/cn) skip without privileges instead of
# failing on missing CAP_NET_ADMIN in the unprivileged build.
RUN mkdir -p /out && useradd -m builder && chown -R builder:builder /src /out
USER builder
RUN go vet ./... && go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/concord ./cmd/concord

FROM debian:bookworm-slim
COPY --from=builder /out/concord /concord
ENTRYPOINT ["/concord"]
CMD ["--help"]
