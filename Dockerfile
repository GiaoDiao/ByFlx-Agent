# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
WORKDIR /src
ENV GOWORK=off
COPY pkg/protocol/go.mod pkg/protocol/go.sum ./pkg/protocol/
COPY agent/go.mod agent/go.sum ./agent/
RUN cd agent && go mod download
COPY pkg/protocol ./pkg/protocol
COPY agent ./agent
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=dev
ARG GIT_COMMIT=docker
ARG GITHUB_REPO=GiaoDiao/ByFlx-Agent
ENV CGO_ENABLED=0
RUN mkdir -p /out/data && chown 10001:10001 /out/data && chmod 0700 /out/data && \
    cd agent && GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOARM="${TARGETVARIANT#v}" \
    go build -trimpath -ldflags="-s -w -X main.Version=$VERSION -X main.GitCommit=$GIT_COMMIT -X main.DefaultGitHubRepo=$GITHUB_REPO" -o /out/byflx-agent ./cmd/agent

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/GiaoDiao/ByFlx-Agent"
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/local/go/lib/time/zoneinfo.zip /zoneinfo.zip
COPY --from=builder /out/byflx-agent /byflx-agent
COPY --from=builder --chown=10001:10001 /out/data /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 49152/tcp
ENV SERVER_URL=wss://edge.byflx.com/ws/agent DATA_DIR=/data ZONEINFO=/zoneinfo.zip INSTALL_MODE=docker ALLOW_REMOTE_UPGRADE=false LISTEN_PORT=49152 GOMEMLIMIT=140MiB
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["/byflx-agent", "-healthcheck"]
ENTRYPOINT ["/byflx-agent"]
