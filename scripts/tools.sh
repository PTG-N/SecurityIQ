#!/usr/bin/env bash
#
# SecurityIQ integrated tools — one command for the three anchor tools.
#
#   ./scripts/tools.sh up      start Wazuh + Greenbone (and AWX if configured)
#   ./scripts/tools.sh down    stop them, keeping data volumes
#   ./scripts/tools.sh status  what is running, and what SecurityIQ can reach
#   ./scripts/tools.sh logs    follow logs
#
# Greenbone already ships a complete community compose in ./greenbone, so this
# drives that rather than re-declaring 15 services. Wazuh lives in
# docker-compose.tools.yml. AWX is deliberately not started here — see
# docs/tools-setup.md for why.

set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[32m'; RED=$'\033[31m'
YELLOW=$'\033[33m'; RESET=$'\033[0m'

ok()   { printf '  %s✓%s %s\n' "$GREEN" "$RESET" "$1"; }
bad()  { printf '  %s✗%s %s\n' "$RED"   "$RESET" "$1"; }
warn() { printf '  %s!%s %s\n' "$YELLOW" "$RESET" "$1"; }
head_() { printf '\n%s%s%s\n' "$BOLD" "$1" "$RESET"; }

# Docker Desktop's allocation, in GB. Wazuh + Greenbone need roughly 5.5 GB free.
check_memory() {
  local total
  total=$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)
  local gb=$(( total / 1073741824 ))
  if [ "$gb" -lt 8 ]; then
    warn "Docker has ${gb} GB allocated. Wazuh + Greenbone need ~5.5 GB free."
    warn "If containers are OOM-killed, raise it in Docker Desktop → Settings → Resources."
  fi
}

up() {
  check_memory

  head_ "Starting Wazuh (indexer, manager, dashboard)"
  docker compose -f docker-compose.tools.yml --profile wazuh up -d

  head_ "Starting Greenbone / OpenVAS"
  if [ -f greenbone/compose.yaml ]; then
    # The adapter compose overlays the SecurityIQ-facing REST API on :18081.
    gb_files=(-f greenbone/compose.yaml)
    [ -f greenbone/compose.adapter.yaml ] && gb_files+=(-f greenbone/compose.adapter.yaml)
    [ -f greenbone/compose.http.yaml ]    && gb_files+=(-f greenbone/compose.http.yaml)

    docker compose "${gb_files[@]}" up -d

    # The plain-HTTP console config cannot be bind-mounted: /etc/nginx/conf.d is
    # a read-only volume mount, so Docker cannot create a mountpoint inside it.
    # Copy it into the volume instead, then restart nginx to pick it up.
    if [ -f greenbone/nginx-http.conf ]; then
      cfg_vol=$(docker volume ls -q | grep -i 'greenbone.*nginx_config' | head -1)
      if [ -n "$cfg_vol" ]; then
        docker run --rm -v "${cfg_vol}:/cfg" -v "$(pwd)/greenbone:/src:ro" alpine \
          sh -c 'cp /src/nginx-http.conf /cfg/zz-http.conf && chmod 644 /cfg/zz-http.conf' >/dev/null 2>&1 \
          && docker compose "${gb_files[@]}" up -d --force-recreate nginx >/dev/null 2>&1 \
          && ok "Greenbone console published over HTTP on 9393 (no certificate warning)"
      fi
    fi
  else
    bad "greenbone/compose.yaml not found — skipping"
  fi

  head_ "Starting Fleet, Velociraptor and ClamAV"
  docker compose -f docker-compose.endpoint-security.yml --profile endpoint-security up -d 2>&1 | tail -4

  head_ "AWX"
  if [ -n "${AWX_API_URL:-}" ] && [ -f docker-compose.awx.yml ]; then
    docker compose -f docker-compose.awx.yml up -d
  else
    warn "Not started. AWX no longer supports docker-compose upstream and needs"
    warn "~2.5 GB on top of the above. See docs/tools-setup.md § AWX."
  fi

  head_ "First start takes a while"
  echo "  ${DIM}Wazuh indexer ~2 min · manager ~3 min · Greenbone feed sync 20-60 min${RESET}"
  echo "  ${DIM}Greenbone reports unhealthy until its vulnerability feed finishes importing.${RESET}"
  echo
  echo "  Watch progress:  ./scripts/tools.sh status"
}

down() {
  head_ "Stopping (data volumes are kept)"
  docker compose -f docker-compose.tools.yml --profile wazuh down
  [ -f greenbone/compose.yaml ] && docker compose -f greenbone/compose.yaml down
  [ -f docker-compose.awx.yml ] && docker compose -f docker-compose.awx.yml down
  ok "stopped"
}

# Probe the endpoint SecurityIQ itself would call, not just "is the container up".
probe() {
  local name="$1" url="$2" expect="${3:-}" auth="${4:-}"
  local code
  # --max-time bounds a hanging TLS handshake; tail -c4 guards against curl
  # emitting more than one status line, which otherwise yields "000000".
  if [ -n "$auth" ]; then
    code=$(curl -sk -u "$auth" -o /dev/null --max-time 5 -w '%{http_code}' "$url" 2>/dev/null | tail -c 4 | tr -d '\n')
  else
    code=$(curl -sk -o /dev/null --max-time 5 -w '%{http_code}' "$url" 2>/dev/null | tail -c 4 | tr -d '\n')
  fi
  case "$code" in
    [1-5][0-9][0-9]) ;;
    *) code="---" ;;
  esac

  if [ "$code" = "---" ]; then
    bad  "$(printf '%-24s' "$name") no response  ${DIM}${url}${RESET}"
  elif [ -n "$expect" ] && [ "$code" != "$expect" ]; then
    warn "$(printf '%-24s' "$name") HTTP ${code}     ${DIM}${url}${RESET}"
  else
    ok   "$(printf '%-24s' "$name") HTTP ${code}     ${DIM}${url}${RESET}"
  fi
}

status() {
  head_ "Containers"
  docker ps --filter name=securityiq --filter name=greenbone --filter name=awx \
    --format '  {{printf "%-34s" .Names}} {{.Status}}' 2>/dev/null | head -30

  head_ "Endpoints SecurityIQ reads"
  # The indexer serves HTTPS with authentication once certificates are in place;
  # probing it over plain HTTP reports "no response" for a healthy service.
  probe "Wazuh manager API"  "https://localhost:55000/"
  probe "Wazuh indexer"      "https://localhost:9200/_cluster/health" "" "admin:admin"
  probe "Greenbone adapter"  "http://localhost:18081/health"
  probe "Fleet (osquery)"    "${FLEET_URL:-https://localhost:8080}/healthz"
  probe "Velociraptor API"   "${VELOCIRAPTOR_API_URL:-https://localhost:8001}/"
  probe "AWX API"            "${AWX_API_URL:-http://localhost:8052}/api/v2/ping/"

  head_ "Dashboards (the Open Dashboard links)"
  probe "Wazuh dashboard"    "https://localhost/"
  probe "Greenbone GSA"      "http://localhost:9393/"
  probe "Fleet console"      "${FLEET_URL:-https://localhost:8080}/"
  probe "Velociraptor GUI"   "https://localhost:18889/"
  probe "AWX web"            "${AWX_API_URL:-http://localhost:8052}/"

  head_ "What SecurityIQ reports"
  if curl -sf --max-time 3 http://localhost:8000/health >/dev/null 2>&1; then
    local token
    token=$(curl -s --max-time 5 -X POST http://localhost:8000/api/v1/auth/dev-login \
      -H 'Content-Type: application/json' -d '{"email":"ciso@securityiq.dev"}' \
      | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    curl -s --max-time 10 -H "Authorization: Bearer $token" \
      http://localhost:8000/api/v1/integrations/health \
      -o /tmp/siq-health.json 2>/dev/null
    python3 - <<'PYEOF' 2>/dev/null || echo "  (could not read integration health)"
import json
rows = json.load(open('/tmp/siq-health.json'))
for h in rows:
    mark = '\033[32m*\033[0m' if h['health'] == 'healthy' else '\033[33m!\033[0m'
    print('  %s %-14s %-16s %s' % (mark, h['metadata']['key'], h['health'], h['detail'][:60]))
PYEOF
  else
    warn "SecurityIQ API is not running on :8000 — start it with npm run dev"
  fi
  echo
}

case "${1:-status}" in
  up) up ;;
  down) down ;;
  status) status ;;
  logs) docker compose -f docker-compose.tools.yml --profile wazuh logs -f ;;
  *) echo "usage: $0 {up|down|status|logs}"; exit 1 ;;
esac
