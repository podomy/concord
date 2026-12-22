# CI layer-cache smoke build only. This image is never pushed or
# published: Concord is deployed as a host binary built from source
# (docs/build.md), not run in a container. The Dockerfile exists so
# the Blacksmith-cached Docker build in CI exercises the same
# `go build` the release artifacts use and keeps the layer cache warm.
FROM golang:1.26-bookworm AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/concord ./cmd/concord

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/concord /concord

ENTRYPOINT ["/concord"]
