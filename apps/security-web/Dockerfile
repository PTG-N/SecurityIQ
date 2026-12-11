# SecurityIQ console (Next.js). Build from the REPOSITORY ROOT:
#
#   docker build -f apps/security-web/Dockerfile \
#     --build-arg NEXT_PUBLIC_API_URL=http://localhost:8000 -t securityiq-web .
#
# NEXT_PUBLIC_* values are compiled into the browser bundle, so they are
# build arguments: the API URL the BROWSER uses, and NEXT_PUBLIC_LOCAL_PILOT=1
# only for the local pilot stack (lists its users on the dev sign-in page).
# Runs as the unprivileged "node" user on port 3100.

ARG NODE_IMAGE=node:22-bookworm-slim

FROM ${NODE_IMAGE} AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY services/security-api/package.json services/security-api/
COPY apps/security-web/package.json apps/security-web/
RUN npm ci --no-audit --no-fund --workspace @securityiq/web --include-workspace-root
COPY apps/security-web/ apps/security-web/
ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ARG NEXT_PUBLIC_LOCAL_PILOT=
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL} \
    NEXT_PUBLIC_LOCAL_PILOT=${NEXT_PUBLIC_LOCAL_PILOT} \
    NEXT_TELEMETRY_DISABLED=1
RUN npm run build -w @securityiq/web

FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
WORKDIR /app
COPY package.json package-lock.json ./
COPY services/security-api/package.json services/security-api/
COPY apps/security-web/package.json apps/security-web/
RUN npm ci --no-audit --no-fund --omit=dev --workspace @securityiq/web --include-workspace-root \
 && npm cache clean --force
COPY --from=build /app/apps/security-web/.next apps/security-web/.next
COPY apps/security-web/next.config.js apps/security-web/
RUN chown -R node:node /app/apps/security-web/.next
USER node
WORKDIR /app/apps/security-web
EXPOSE 3100
CMD ["node", "/app/node_modules/next/dist/bin/next", "start", "-p", "3100"]
