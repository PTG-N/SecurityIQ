#!/usr/bin/env bash
#
# SecurityIQ LOCAL PILOT: the whole stack on this machine with Docker.
#
#   scripts/local-pilot.sh up       build, start, wait, set up; prints the console
#                                   URL, sign-in and the agent commands
#   scripts/local-pilot.sh status   containers, readiness, enrolled devices
#   scripts/local-pilot.sh token    a new fleet enrolment token (and the agent commands)
#   scripts/local-pilot.sh down     stop (data and keys are kept)
#   scripts/local-pilot.sh reset    stop and delete everything: database, keys, CAs
#                                   (enrolled agents must be re-installed)
#
# Environment (optional): SIQ_PILOT_HOSTS  this machine's address(es) the VMs
# use, comma-separated (default: the address of the default route);
# SIQ_API_PORT, SIQ_WEB_PORT, SIQ_PROXY_PORT (8000, 3100, 8443).
#
# NOT FOR PRODUCTION: development sign-in without a password (bound to
# 127.0.0.1), development key files. See deploy/local-pilot/README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PILOT="$ROOT/deploy/local-pilot"
STATE="$PILOT/.state"
COMPOSE=(docker compose -f "$PILOT/docker-compose.yml")
export SIQ_API_PORT="${SIQ_API_PORT:-8000}" SIQ_WEB_PORT="${SIQ_WEB_PORT:-3100}" SIQ_PROXY_PORT="${SIQ_PROXY_PORT:-8443}"

die() { echo "local-pilot: $*" >&2; exit 1; }

need_docker() {
  command -v docker >/dev/null 2>&1 || die "Docker is not installed (https://docs.docker.com/engine/install/ or Docker Desktop)."
  docker info >/dev/null 2>&1 || die "Docker is not running, or this user may not use it (try: sudo usermod -aG docker \$USER, then log in again)."
  docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin is missing (docker compose version)."
}

# This machine's address on the network the VMs use.
host_addresses() {
  if [ -n "${SIQ_PILOT_HOSTS:-}" ]; then echo "$SIQ_PILOT_HOSTS"; return; fi
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)"
  fi
  if [ -z "$ip" ] && command -v hostname >/dev/null 2>&1; then ip="$(hostname -I 2>/dev/null | awk '{print $1}')"; fi
  if [ -z "$ip" ]; then ip="$(ipconfig getifaddr en0 2>/dev/null || true)"; fi
  echo "${ip:-127.0.0.1}"
}

prepare_env() {
  mkdir -p "$STATE"
  chmod 700 "$STATE"
  export SIQ_PILOT_HOSTS; SIQ_PILOT_HOSTS="$(host_addresses)"
  export SIQ_ALLOW_HOSTS="$SIQ_PILOT_HOSTS"
  export SIQ_HOST_UID; SIQ_HOST_UID="$(id -u)"
}

wait_for() { # name url seconds [curl args...]
  local name="$1" url="$2" secs="$3"; shift 3
  local i
  for ((i = 0; i < secs; i += 3)); do
    if curl -fsS -o /dev/null "$@" "$url" 2>/dev/null; then echo "  $name is up"; return 0; fi
    sleep 3
  done
  "${COMPOSE[@]}" ps
  "${COMPOSE[@]}" logs --tail 80 security-api agentproxy migrate || true
  die "$name did not come up within ${secs}s ($url)"
}

setup() { # mode -> KEY=VALUE lines on stdout
  "${COMPOSE[@]}" --profile tools run --rm -T pilot-setup node /local-pilot/setup.mjs "$1"
}

print_agent_commands() {
  local token="$1" expires="$2" host server
  host="${SIQ_PILOT_HOSTS%%,*}"
  server="https://$host:$SIQ_PROXY_PORT"
  cat <<EOF

=== Agent ===
Enrolment token (reusable, up to 20 devices, group local-pilot, expires $expires):
  $token
Agent kit for VMs (binaries, ca.pem, rules, installers - no secrets): $STATE/agent
Server URL for agents: $server   (this machine: https://localhost:$SIQ_PROXY_PORT)

Linux VM or this machine - quick test in a terminal (stop with Ctrl+C):
  cd $STATE/agent
  sudo env SECURITYIQ_ENROLMENT_SECRET='$token' ./securityiq-agent-linux-amd64 serve \\
    --server $server --ca ca.pem --rules rules/baseline.json --state /var/tmp/siq-agent-state

Linux VM - install as a service:
  sudo env SECURITYIQ_ENROLMENT_SECRET='$token' ./install-agent.sh --server $server \\
    --binary ./securityiq-agent-linux-amd64 --ca ./ca.pem

Windows VM - elevated PowerShell in the copied agent folder:
  \$env:SECURITYIQ_ENROLMENT_SECRET = '$token'
  .\\securityiq-agent-windows-amd64.exe serve --server $server --ca .\\ca.pem --rules .\\rules\\baseline.json --state C:\\siq-test\\agent-state
  # or install as a service:
  .\\install-agent.ps1 -Server $server -Binary .\\securityiq-agent-windows-amd64.exe -CaFile .\\ca.pem

Isolation cuts the device off everything except this machine: test it on a VM, never on the machine running Docker.
EOF
}

kv() { sed -n "s/^$1=//p" | tail -n1; }

cmd_up() {
  need_docker
  prepare_env
  echo "== building images (the first time takes several minutes)"
  "${COMPOSE[@]}" --profile tools build
  echo "== generating local keys and secrets into $STATE"
  "${COMPOSE[@]}" run --rm local-pilot-init
  cp "$ROOT/scripts/install-agent.sh" "$ROOT/scripts/install-agent.ps1" \
     "$ROOT/scripts/windows/release-isolation-breakglass.ps1" "$ROOT/scripts/windows/release-app-control-breakglass.ps1" "$ROOT/scripts/linux/release-isolation-breakglass.sh" "$STATE/agent/" 2>/dev/null || true
  cp "$STATE/agent/rules/baseline.json" "$STATE/agent/baseline.json" 2>/dev/null || true
  echo "== starting"
  "${COMPOSE[@]}" up -d
  wait_for "API" "http://127.0.0.1:$SIQ_API_PORT/health" 300
  wait_for "console" "http://127.0.0.1:$SIQ_WEB_PORT/login" 300
  # Any HTTP answer through TLS with the pinned CA proves the proxy path.
  for i in $(seq 1 40); do
    code="$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$STATE/agent/ca.pem" "https://localhost:$SIQ_PROXY_PORT/api/v1/agent-control/session" -X POST 2>/dev/null || true)"
    [ "$code" != "000" ] && [ -n "$code" ] && { echo "  agent proxy is up (TLS verified)"; break; }
    [ "$i" = 40 ] && die "the agent proxy did not answer on https://localhost:$SIQ_PROXY_PORT"
    sleep 3
  done
  echo "== setting up the pilot (token, policy, test YARA set)"
  out="$(setup up)" || { echo "$out"; die "pilot set-up failed"; }
  echo "$out" | grep -v '^SIQ_'
  token="$(echo "$out" | kv SIQ_TOKEN)"; expires="$(echo "$out" | kv SIQ_TOKEN_EXPIRES)"
  [ -n "$token" ] || die "no enrolment token was returned"
  umask 077; printf '%s\n' "$token" > "$STATE/enrolment-token.txt"
  cat <<EOF

=== SecurityIQ local pilot is running ===
Console:  http://localhost:$SIQ_WEB_PORT   (open it on THIS machine)
Sign in:  "Local pilot: Admin"     pilot-admin@securityiq.dev     (everything except approving)
          "Local pilot: Approver"  pilot-approver@securityiq.dev  (approves isolate / collect)
          Development sign-in: no password; the console and API listen on 127.0.0.1 only.
Then:     Agent Fleet -> Devices -> your device.
EOF
  print_agent_commands "$token" "$expires"
}

cmd_token() {
  need_docker
  prepare_env
  out="$(setup token)" || { echo "$out"; die "could not create a token (is the stack up?)"; }
  token="$(echo "$out" | kv SIQ_TOKEN)"; expires="$(echo "$out" | kv SIQ_TOKEN_EXPIRES)"
  umask 077; printf '%s\n' "$token" > "$STATE/enrolment-token.txt"
  print_agent_commands "$token" "$expires"
}

cmd_policy() {
  need_docker
  prepare_env
  setup policy | grep -v '^SIQ_'
}

cmd_status() {
  need_docker
  prepare_env
  "${COMPOSE[@]}" ps
  echo
  setup status || echo "(the API is not answering: run '$0 up')"
  echo
  echo "Console: http://localhost:$SIQ_WEB_PORT   Agents: https://${SIQ_PILOT_HOSTS%%,*}:$SIQ_PROXY_PORT"
}

cmd_down() {
  need_docker
  "${COMPOSE[@]}" --profile tools down
  echo "stopped; data and keys kept in Docker volumes and $STATE ('$0 up' starts again)"
}

cmd_reset() {
  need_docker
  "${COMPOSE[@]}" --profile tools down -v --remove-orphans
  if [ -d "$STATE" ]; then
    # Files there belong to container users; delete them from a container.
    docker run --rm -v "$STATE:/state" --user 0 --entrypoint /usr/local/bin/agentproxy \
      securityiq-local-pilot/agentproxy:latest pilot-init -state /state -wipe 2>/dev/null \
      || rm -rf "${STATE:?}"/* 2>/dev/null || true
    rmdir "$STATE" 2>/dev/null || true
  fi
  echo "reset: database, uploads, keys and CAs deleted. Agents enrolled before must be uninstalled with purge and enrolled again."
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  token) cmd_token ;;
  policy) cmd_policy ;;
  reset) cmd_reset ;;
  *) sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
