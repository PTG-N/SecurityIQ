# SecurityIQ event ingestion service (docs/agent/EVENT-PIPELINE.md) and its
# load generator. Build context: services/ingest
#
#   docker build -t securityiq-ingest services/ingest
#
# Standard-library Go only; no module download. Runs as uid 10002 except
# "pilot-init", which the local pilot runs as root to set file owners.
ARG GO_IMAGE=golang:1.26-alpine
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
RUN go build -ldflags "-s -w" -o /out/ingest ./cmd/ingest \
 && go build -ldflags "-s -w" -o /out/loadgen ./cmd/loadgen

FROM alpine:3.20
RUN adduser -D -H -u 10002 ingest
COPY --from=build /out/ingest /usr/local/bin/ingest
COPY --from=build /out/loadgen /usr/local/bin/loadgen
USER 10002
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ingest"]
CMD ["serve"]
