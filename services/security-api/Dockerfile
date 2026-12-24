# SecurityIQ API image. Build from the REPOSITORY ROOT (one npm lockfile
# for the workspaces):
#
#   docker build -f services/security-api/Dockerfile -t securityiq-api .
#
# Targets:
#   runtime (default)  node dist/main.js, production dependencies only
#   migrate            source + dev dependencies, for TypeORM migrations and
#                      the seed (npm run migration:run / npm run seed)
# Both run as the unprivileged "node" user. Configuration is environment
# only (see .env.example and docs/agent/DEPLOY-SERVER.md); nothing secret
# is baked in.

ARG NODE_IMAGE=node:22-bookworm-slim
ARG GO_IMAGE=golang:1.24-bookworm

# siq-filescan: the agent's own prevent engine as a fixed-argument CLI, for
# scanning uploaded files on the server (decision 15, docs/agent/scope/detect.md).
# Standard-library Go only; no module download.
FROM ${GO_IMAGE} AS filescan
WORKDIR /src
COPY agent/securityiq-agent/go.mod agent/securityiq-agent/go.sum ./
COPY agent/securityiq-agent/cmd/filescan/ cmd/filescan/
COPY agent/securityiq-agent/internal/ internal/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
RUN go build -ldflags "-s -w" -o /out/siq-filescan ./cmd/filescan

FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY services/security-api/package.json services/security-api/
COPY apps/security-web/package.json apps/security-web/
RUN npm ci --no-audit --no-fund --workspace @securityiq/api --include-workspace-root

FROM deps AS build
COPY services/security-api/ services/security-api/
RUN npm run build -w @securityiq/api

FROM build AS migrate
RUN chown -R node:node /app/services/security-api
USER node
WORKDIR /app/services/security-api
CMD ["npm", "run", "migration:run"]

FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
COPY services/security-api/package.json services/security-api/
COPY apps/security-web/package.json apps/security-web/
RUN npm ci --no-audit --no-fund --omit=dev --workspace @securityiq/api --include-workspace-root \
 && npm cache clean --force
COPY --from=build /app/services/security-api/dist services/security-api/dist
COPY --from=filescan /out/siq-filescan /usr/local/bin/siq-filescan
# The detection library (docs/agent/DETECTION-CONTENT.md): data only, verified at start-up.
COPY content/detections/ /app/content/detections/
# Writable data (filesystem storage backend, rotated dev keys) lives in /data.
RUN mkdir -p /data && chown node:node /data
USER node
WORKDIR /app/services/security-api
EXPOSE 8000
CMD ["node", "dist/main.js"]
