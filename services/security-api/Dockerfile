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
# Writable data (filesystem storage backend, rotated dev keys) lives in /data.
RUN mkdir -p /data && chown node:node /data
USER node
WORKDIR /app/services/security-api
EXPOSE 8000
CMD ["node", "dist/main.js"]
