# SPDX-License-Identifier: Apache-2.0
# The orchestration controller (orchestrator/cmd/controller), built from this checkout with the
# module's own pinned go.sum (GOFLAGS=-mod=readonly, GOTOOLCHAIN=local: the image's Go must be
# the module's), and the lab's configuration and entrypoint (config/orchestrator/,
# orchestrator/entrypoint.sh).  The image is both the build and the runtime: the lab's agent runner
# runs /bin/sh sessions.  Build context is the repository root:
#   docker build -f compose/lab-in-a-box/orchestrator/Dockerfile .
FROM golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOWORK=off CGO_ENABLED=0
WORKDIR /src/orchestrator
COPY orchestrator/go.mod orchestrator/go.sum /src/orchestrator/
RUN go mod download
COPY orchestrator /src/orchestrator
RUN go build -trimpath -o /usr/local/bin/controller ./cmd/controller \
 && go clean -cache -modcache \
 && groupadd --system --gid 10030 hnx-orchestrator \
 && useradd --system --uid 10030 --gid 10030 --no-create-home hnx-orchestrator \
 && install -d -o hnx-orchestrator -g hnx-orchestrator -m 0700 /var/lib/orchestrator
# root-owned and read-only to the controller: its configuration and its one profile
COPY compose/lab-in-a-box/config/orchestrator /etc/orchestrator
COPY compose/lab-in-a-box/orchestrator/entrypoint.sh /app/entrypoint.sh
USER 10030:10030
