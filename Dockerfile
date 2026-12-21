# syntax=docker/dockerfile:1

ARG GOLANG_VERSION=1.27
# renovate: datasource=docker depName=alpine
ARG ALPINE_VERSION=3.25
# renovate: datasource=docker depName=tonistiigi/xx
ARG XX_VERSION=1.10.0

ARG ROOT_SIGNING_VERSION=c3310c530ba900dec2a2f1ee093f35c5d2de37f4

ARG DOCKER_HARDENED_IMAGES_KEYRING_VERSION=04ae44966821da8e5cdcb4c51137dee69297161a

FROM --platform=$BUILDPLATFORM tonistiigi/xx:${XX_VERSION} AS xx

FROM scratch AS sigstore-root-signing
ARG ROOT_SIGNING_VERSION
ADD --keep-git-dir=true https://github.com/sigstore/root-signing.git#${ROOT_SIGNING_VERSION} /

FROM scratch AS tuf-root-files
COPY --from=sigstore-root-signing metadata/root.json metadata/snapshot.json metadata/timestamp.json metadata/targets.json /
COPY --parents --from=sigstore-root-signing targets/trusted_root.json /

FROM alpine:${ALPINE_VERSION} AS tuf-root-update
RUN apk add --no-cache git
WORKDIR /out
RUN --mount=type=bind,source=Dockerfile,target=/src/Dockerfile \
    --mount=type=bind,from=sigstore-root-signing,target=/sigstore-root-signing \
    --mount=type=bind,from=tuf-root-files,target=/a \
    --mount=type=bind,source=roots/tuf-root,target=/b <<EOT
  set -eu
  if diff -ruN /a /b; then
    exit 0
  else
    [ "$?" -eq 1 ] || exit 1
  fi
  sha="$(git -C /sigstore-root-signing rev-parse HEAD)"
  echo "Updating ROOT_SIGNING_VERSION in Dockerfile to ${sha}"
  sed "s/^ARG ROOT_SIGNING_VERSION=.*/ARG ROOT_SIGNING_VERSION=${sha}/" /src/Dockerfile > Dockerfile
  mkdir roots
  cp -R /a roots/tuf-root
EOT

FROM scratch AS tuf-root
COPY --from=tuf-root-update /out /

FROM alpine:${ALPINE_VERSION} AS validate-tuf-root
RUN --mount=type=bind,from=tuf-root-files,target=/a \
    --mount=type=bind,source=roots/tuf-root,target=/b \
    diff -ruN /a /b

FROM scratch AS dhi-keyring
ARG DOCKER_HARDENED_IMAGES_KEYRING_VERSION
ADD https://www.github.com/docker-hardened-images/keyring.git#${DOCKER_HARDENED_IMAGES_KEYRING_VERSION} /

FROM scratch AS dhi-pubkey
COPY --from=dhi-keyring /publickey/dhi-latest.pub /dhi.pub

FROM alpine:${ALPINE_VERSION} AS validate-dhi-pubkey
RUN --mount=type=bind,from=dhi-pubkey,target=/a \
    --mount=type=bind,source=roots/dhi,target=/b \
    diff -u /a/dhi-latest.pub /b/dhi.pub

FROM --platform=$BUILDPLATFORM golang:${GOLANG_VERSION}-alpine${ALPINE_VERSION} AS build
COPY --from=xx / /
WORKDIR /go/src/github.com/moby/policy-helpers
ARG TARGETPLATFORM
RUN --mount=target=. xx-go build -o /out/policy-helper ./cmd/policy-helper

FROM scratch AS binary
COPY --from=build /out/policy-helper /
