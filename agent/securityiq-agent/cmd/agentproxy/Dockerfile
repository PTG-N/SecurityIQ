# Local pilot agent proxy (cmd/agentproxy), the access gateway (cmd/accessgw),
# the access broker and app connector (cmd/accessbroker, cmd/accessconnector),
# plus the agent binaries the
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
 && go build -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=${AGENT_VERSION}" -o /out/accessgw ./cmd/accessgw \
 && go build -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=${AGENT_VERSION}" -o /out/accessbroker ./cmd/accessbroker \
 && go build -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=${AGENT_VERSION}" -o /out/accessconnector ./cmd/accessconnector \
 && for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do \
      os=${t%/*}; arch=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe; \
      GOOS=$os GOARCH=$arch go build -ldflags "-s -w -X github.com/securityiq/agent/internal/collect.AgentVersion=${AGENT_VERSION}" \
        -o /out/agents/securityiq-agent-$os-$arch$ext ./cmd/agent || exit 1; \
    done \
 && mkdir -p /out/agents/rules && cp rules/baseline.json /out/agents/rules/

FROM alpine:3.20
RUN adduser -D -H -u 10001 agentproxy
COPY --from=build /out/agentproxy /usr/local/bin/agentproxy
# The access gateway (decision 14), run by the "access" profile of the local pilot.
COPY --from=build /out/accessgw /usr/local/bin/accessgw
# Zero-trust access without VPN (decision 17 item 6, ZTA-BROKER.md): broker and app connector.
COPY --from=build /out/accessbroker /usr/local/bin/accessbroker
COPY --from=build /out/accessconnector /usr/local/bin/accessconnector
RUN for d in accessgw accessbroker accessconnector; do mkdir -p /var/lib/$d && chown 10001:10001 /var/lib/$d && chmod 0700 /var/lib/$d; done
COPY --from=build /out/agents /opt/agents
USER 10001
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/agentproxy"]
CMD ["serve"]
