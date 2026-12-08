#!/usr/bin/env bash
#
# Start everything: database, security tools, API and web console.
#
#   npm run dev        this script — infra + tools + app
#   npm run dev:lite   API and web only, for fast iteration
#
# ── WHY THE TOOLS DO NOT BLOCK STARTUP ────────────────────────────────────────
# Wazuh takes minutes to become healthy and Greenbone's first feed sync takes
# 20-60. Waiting for them would mean waiting an hour to see a code change.
#
# So the tools are started in the background and the app comes up immediately.
# Every connector already degrades honestly — an unreachable tool reports
# "unreachable" rather than zero — so the console is usable throughout and the
# integration panel turns green on its own as each tool finishes starting.

set -uo pipefail
cd "$(dirname "$0")/.."

BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RESET=$'\033[0m'
say()  { printf '%s%s%s\n' "$BOLD" "$1" "$RESET"; }
note() { printf '  %s%s%s\n' "$DIM" "$1" "$RESET"; }

WITH_TOOLS="${SECURITYIQ_WITH_TOOLS:-1}"

say $'\n1. Database and graph'

# Start only what is not already up. These containers carry fixed names, and a
# compose project in a parent directory may already own them — in which case
# `compose up` fails with a name conflict even though the service is running and
# healthy. Reuse what is there rather than reporting a scary error.
for svc in postgres neo4j; do
  name="securityiq-${svc}"
  state=$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null || echo missing)
  case "$state" in
    running) note "$name already running — reusing it" ;;
    exited|created) docker start "$name" >/dev/null 2>&1 && note "$name started" ;;
    *) docker compose up -d "$svc" 2>&1 | sed 's/^/  /' ;;
  esac
done

# Wait for Postgres only — the API cannot start without it. Neo4j is optional
# (graph projection degrades) so it is not gated on.
printf '  waiting for postgres'
for _ in $(seq 1 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' securityiq-postgres 2>/dev/null)" = "healthy" ] && break
  printf '.'; sleep 2
done
printf ' %sready%s\n' "$GREEN" "$RESET"

if [ "$WITH_TOOLS" = "1" ]; then
  say $'\n2. Security tools (background)'
  note "Wazuh, Greenbone, Fleet, Velociraptor and ClamAV start behind the app."
  note "First run pulls several GB and Greenbone's feed sync takes 20-60 min."
  note "Track them with: npm run tools:status"
  # Detached and silenced: this must never delay or fail the app starting.
  ( bash scripts/tools.sh up > /tmp/securityiq-tools-start.log 2>&1 & ) 2>/dev/null
  note "log: /tmp/securityiq-tools-start.log"
else
  say $'\n2. Security tools'
  note "Skipped (SECURITYIQ_WITH_TOOLS=0)."
fi

say $'\n3. API and web console'
note "api  http://localhost:8000    docs http://localhost:8000/docs"
note "web  http://localhost:3100"
echo
exec npx concurrently -n api,web -c blue,green "npm:dev:api" "npm:dev:web"
