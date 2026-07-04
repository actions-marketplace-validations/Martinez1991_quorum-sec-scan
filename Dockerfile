# syntax=docker/dockerfile:1

# ─────────────────────────────────────────────────────────────────────────────
# quorum:slim — only the orchestrator. Scanners are expected to already be on
# PATH (mounted in, or present in the CI runner). Tiny image, BYO-scanners.
# ─────────────────────────────────────────────────────────────────────────────

FROM golang:1.26-alpine@sha256:3ad57304ad93bbec8548a0437ad9e06a455660655d9af011d58b993f6f615648 AS build
WORKDIR /src
# Cache modules first.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/quorum ./cmd/quorum

FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache ca-certificates
COPY --from=build /out/quorum /usr/local/bin/quorum
# Bundle the default crosswalks + advisory knowledge pack so they ship with the image.
COPY crosswalk /opt/quorum/crosswalk
COPY knowledge /opt/quorum/knowledge
WORKDIR /work
ENTRYPOINT ["quorum"]
CMD ["--help"]
