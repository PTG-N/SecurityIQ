#!/usr/bin/env bash
#
# SecurityIQ demo — start everything.
#
#   ./scripts/demo-start.sh
#
# Idempotent: safe to re-run. Waits for each service to be genuinely ready
# rather than sleeping a fixed time and hoping.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"

green() { printf '\033[32m%s\033[0m\n' "$1"; }
red()   { printf '\033[31m%s\033[0m\n' "$1"; }
step()  { printf '\n\033[1m▸ %s\033[0m\n' "$1"; }

wait_for() { # wait_for <name> <url> <seconds>
  local name="$1" url="$2" max="${3:-90}" i=0
  printf '  waiting for %s' "$name"
  while [ $i -lt "$max" ]; do
    if curl -sf -o /dev/null "$url" 2>/dev/null; then printf ' ok\n'; return 0; fi
    printf '.'; sleep 2; i=$((i+2))
  done
  printf ' TIMEOUT\n'; return 1
}

# ── 0 · Prerequisites ───────────────────────────────────────────────────────
step "Checking prerequisites"
missing=0
for cmd in node npm docker curl python3; do
  if command -v "$cmd" >/dev/null 2>&1; then
    green "  ✓ $cmd"
  else
    red "  ✗ $cmd — required"; missing=1
  fi
done
docker info >/dev/null 2>&1 || { red "  ✗ Docker daemon not running — start Docker Desktop"; missing=1; }
[ "$missing" -eq 1 ] && exit 1

[ -f .env ] || { cp .env.example .env; green "  created .env from template"; }
[ -d node_modules ] || { step "Installing dependencies (first run, ~1 min)"; npm install --no-audit --no-fund; }

# ── 1 · Infrastructure ──────────────────────────────────────────────────────
step "Starting PostgreSQL and Neo4j"
docker compose up -d postgres neo4j >/dev/null 2>&1
printf '  waiting for postgres'
for i in $(seq 1 45); do
  docker exec securityiq-postgres pg_isready -U postgres -d securityiq >/dev/null 2>&1 && { printf ' ok\n'; break; }
  printf '.'; sleep 2
done
wait_for "neo4j" "http://localhost:7474" 120 || red "  neo4j not ready — graph views will be empty (everything else still works)"

# ── 2 · Schema and seed data ────────────────────────────────────────────────
step "Applying migrations and seed data"
npm run migrate >/tmp/siq-migrate.log 2>&1 \
  && green "  ✓ migrations applied" \
  || { red "  ✗ migration failed — see /tmp/siq-migrate.log"; tail -5 /tmp/siq-migrate.log; exit 1; }
npm run seed >/tmp/siq-seed.log 2>&1 \
  && green "  ✓ seed data loaded" \
  || red "  seed reported an issue — see /tmp/siq-seed.log"

# ── 3 · Contract mocks for Wazuh / GVM / AWX ────────────────────────────────
# These stand in for the three external engines so the demo runs without
# provisioning ~12 GB of infrastructure. Point the *_API_URL variables at real
# systems and the same demo runs unchanged.
step "Starting external-system contract mocks"
if lsof -ti:8010 >/dev/null 2>&1; then
  green "  ✓ mocks already running"
else
  nohup node tools/mock-externals/server.js >/tmp/siq-mocks.log 2>&1 &
  wait_for "mock Wazuh/GVM/AWX" "http://localhost:8013/state" 30
fi

# ── 4 · Application ─────────────────────────────────────────────────────────
step "Starting API and web console"
if lsof -ti:8000 >/dev/null 2>&1 && lsof -ti:3100 >/dev/null 2>&1; then
  green "  ✓ already running"
else
  lsof -ti:8000 | xargs kill -9 2>/dev/null
  lsof -ti:3100 | xargs kill -9 2>/dev/null
  sleep 2
  nohup npm run dev >/tmp/siq-app.log 2>&1 &
  wait_for "API" "http://localhost:8000/health" 120 || { red "  API failed — see /tmp/siq-app.log"; tail -20 /tmp/siq-app.log; exit 1; }
  wait_for "web console" "http://localhost:3100/login" 90
fi

step "Starting AI reasoning service (optional)"
if lsof -ti:8100 >/dev/null 2>&1; then
  green "  ✓ already running"
elif [ -x services/security-ai/.venv/bin/uvicorn ]; then
  (cd services/security-ai && nohup .venv/bin/uvicorn app.main:app --port 8100 >/tmp/siq-ai.log 2>&1 &)
  wait_for "AI service" "http://localhost:8100/health" 30 || red "  AI service unavailable (demo works without it)"
else
  red "  AI service venv not built — skipping (optional)"
fi

# ── 5 · Endpoint agent ──────────────────────────────────────────────────────
step "Enrolling the endpoint agent on this Mac"
if [ ! -x bin/securityiq-agent ]; then
  if command -v docker >/dev/null 2>&1; then
    ./scripts/build-agent.sh >/tmp/siq-agent-build.log 2>&1
    cp dist/agent/securityiq-agent-darwin-"$(uname -m | sed 's/x86_64/amd64/')" bin/securityiq-agent 2>/dev/null
    chmod +x bin/securityiq-agent 2>/dev/null
  fi
fi
if [ -x bin/securityiq-agent ]; then
  mkdir -p agent-state
  SECURITYIQ_ENROLMENT_SECRET=dev-enrolment-secret \
    ./bin/securityiq-agent enrol --state ./agent-state --server http://localhost:8000 2>&1 | sed 's/^/  /'
  ./bin/securityiq-agent run --once --state ./agent-state \
    --rules agent/securityiq-agent/rules/baseline.json --server http://localhost:8000 2>&1 | tail -2 | sed 's/^/  /'
else
  red "  agent binary unavailable — endpoint telemetry will be limited to connector data"
fi

# ── 6 · Populate from the external systems ──────────────────────────────────
step "Syncing Wazuh / AWX / GVM evidence"
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/dev-login \
  -H 'Content-Type: application/json' -d '{"email":"admin@securityiq.dev"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))" 2>/dev/null)
for c in wazuh awx gvm; do
  curl -s -X POST "http://localhost:8000/api/v1/integrations/$c/sync" \
    -H "Authorization: Bearer $TOKEN" \
    | python3 -c "import sys,json;d=json.load(sys.stdin);print(f\"  {'$c':6} collected={d.get('collected',0)} landed={d.get('landed',0)}\")" 2>/dev/null
done

printf '\n\033[1m═══ SecurityIQ is running ═══\033[0m\n\n'
printf '  Web console   \033[36mhttp://localhost:3100\033[0m\n'
printf '  API docs      \033[36mhttp://localhost:8000/docs\033[0m\n'
printf '  Health        \033[36mhttp://localhost:8000/health\033[0m\n'
printf '  Neo4j browser \033[36mhttp://localhost:7474\033[0m  (neo4j / securityiq123)\n\n'
printf '  Sign in with any role — try \033[1mciso@securityiq.dev\033[0m (sees everything)\n'
printf '  Run the end-to-end scenario:  \033[1m./scripts/e2e-scenario.sh\033[0m\n'
printf '  Stop everything:              \033[1m./scripts/demo-stop.sh\033[0m\n\n'
