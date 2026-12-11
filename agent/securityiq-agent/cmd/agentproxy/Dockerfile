# Local pilot agent proxy (cmd/agentproxy) plus the agent binaries the
# local pilot hands out. Build context: agent/securityiq-agent
#
#   docker build -f cmd/agentproxy/Dockerfile -t securityiq-agentproxy agent/securityiq-agent
#
# Standard-library Go only; no module download. Runs as uid 10001 except
# "pilot-init", which the compose file runs as root to set file owners.

ARG GO_IMAGE=golang:1.24-alpine
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/ cmd/
COPY internal/ internal/
COPY rules/ rules/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
ARG AGENT_VERSION=local-pilot
RUN go build -ldflags "-s -w" -o /out/agentproxy ./cmd/agentproxy \
 && for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do \
      os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe; \
      GOOS=$os GOARCH=$arch go build -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=${AGENT_VERSION}" \
        -o /out/agents/securityiq-agent-$os-$arch$ext ./cmd/agent || exit 1; \
    done \
 && mkdir -p /out/agents/rules && cp rules/baseline.json /out/agents/rules/

FROM alpine:3.20
RUN adduser -D -H -u 10001 agentproxy
COPY --from=build /out/agentproxy /usr/local/bin/agentproxy
COPY --from=build /out/agents /opt/agents
USER 10001
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/agentproxy"]
CMD ["serve"]
