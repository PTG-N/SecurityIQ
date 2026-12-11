#!/bin/bash
# release-isolation-breakglass.sh — break-glass: remove SecurityIQ network
# isolation from this Linux host when the console cannot release it (agent
# removed, broken or unreachable).
#
# Normal release is centrally, from the SecurityIQ console
# (RELEASE_ISOLATION). Package removal deliberately leaves the isolation in
# place (docs/agent/DEPLOY-INTERNAL.md, section 14). Run this as root on the
# host's console (or any out-of-band access that does not need the network
# the isolation blocks):
#
#   sudo ./release-isolation-breakglass.sh --reason "INC0012345 agent removed while isolated"
#   sudo ./release-isolation-breakglass.sh --reason "INC0012345 check" --list
#
# What it does:
#   1. refuses without --reason (ticket number and why; at least 8 characters);
#   2. lists the nftables table `inet securityiq_isolation`
#      (internal/sensors/linux/nftables.go IsolationTable) and logs it;
#   3. deletes that one table and nothing else (`nft delete table`);
#   4. moves the agent's isolation record (<state>/isolation-intent.json)
#      aside, so an agent that is reinstalled or restarted does not isolate
#      the host again;
#   5. logs to /var/log/securityiq/breakglass.log and to syslog/journal
#      (tag securityiq-breakglass, facility auth, priority warning).
#
# Options:
#   --reason TEXT   required
#   --list          show what would be removed; change nothing
#   --stop-agent    securityiq-agent.service is running: stop it, release,
#                   start it again. Without it the script refuses while the
#                   agent runs (use the console).
#   --state-dir DIR agent state folder (default: SECURITYIQ_STATE_DIR from
#                   /etc/securityiq/agent.env, else /var/lib/securityiq)
#
# The console still shows the host as isolated afterwards: reconcile there
# (RELEASE_ISOLATION if the agent is installed again).
#
# Exit codes: 0 released or nothing to release, 1 failed, 2 usage (no
# --reason, not root), 3 the agent is running (see --stop-agent).
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

TABLE_FAMILY=inet
TABLE=securityiq_isolation
SERVICE=securityiq-agent.service
LOG_DIR=/var/log/securityiq
LOG_FILE=$LOG_DIR/breakglass.log
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

usage() { sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; }

REASON=""
LIST=0
STOP_AGENT=0
STATE_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --reason) [ $# -ge 2 ] || { echo "--reason needs a value" >&2; exit 2; }; REASON=$2; shift 2 ;;
    --reason=*) REASON=${1#--reason=}; shift ;;
    --list) LIST=1; shift ;;
    --stop-agent) STOP_AGENT=1; shift ;;
    --state-dir) [ $# -ge 2 ] || { echo "--state-dir needs a value" >&2; exit 2; }; STATE_DIR=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

REASON=$(printf '%s' "$REASON" | tr '\r\n' '  ' | sed 's/^ *//; s/ *$//')
if [ "${#REASON}" -lt 8 ]; then
  echo "Refused: --reason is required (at least 8 characters): the ticket number and why the" >&2
  echo "console cannot release this host, e.g. --reason \"INC0012345 agent removed while isolated\"." >&2
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Refused: run as root (sudo)." >&2
  exit 2
fi

# State folder: parsed from agent.env, never sourced.
if [ -z "$STATE_DIR" ]; then
  STATE_DIR=/var/lib/securityiq
  if [ -f /etc/securityiq/agent.env ]; then
    v=$(sed -n 's/^SECURITYIQ_STATE_DIR=//p' /etc/securityiq/agent.env | tail -n 1)
    case "$v" in /*) STATE_DIR=$v ;; esac
  fi
fi

install -d -m 0700 "$LOG_DIR"
WHO="${SUDO_USER:-root}"

log() {
  local line
  line="$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"
  printf '%s\n' "$*"
  printf '%s\n' "$line" >> "$LOG_FILE" || true
}
syslog() { # priority message
  logger -t securityiq-breakglass -p "auth.$1" -- "$2" 2>/dev/null || true
}

log "SecurityIQ isolation break-glass on $(hostname) by $WHO (run $STAMP)"
log "reason: $REASON"
[ "$LIST" -eq 0 ] || log "mode: list only (nothing is changed)"

if ! command -v nft >/dev/null 2>&1; then
  log "nft is not installed: the agent cannot have isolated this host with nftables"
  NFT_OK=0
else
  NFT_OK=1
fi

restart_agent=0
if [ "$LIST" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
  if [ "$STOP_AGENT" -eq 0 ]; then
    log "refused: $SERVICE is running. Release from the console; if the console cannot reach the host, run again with --stop-agent."
    syslog err "break-glass refused on $(hostname) by $WHO: agent running; reason: $REASON"
    exit 3
  fi
  log "stopping $SERVICE"
  systemctl stop "$SERVICE"
  restart_agent=1
fi

# ── Find ────────────────────────────────────────────────────────────────────
have_table=0
if [ "$NFT_OK" -eq 1 ] && nft list table "$TABLE_FAMILY" "$TABLE" >/dev/null 2>&1; then
  have_table=1
  log "nftables: table $TABLE_FAMILY $TABLE present:"
  nft -a list table "$TABLE_FAMILY" "$TABLE" 2>&1 | while IFS= read -r l; do log "  $l"; done
else
  log "nftables: no table $TABLE_FAMILY $TABLE"
fi
records=()
intent=$STATE_DIR/isolation-intent.json
if [ -f "$intent" ] && [ ! -L "$intent" ]; then records+=("$intent"); fi
if [ "${#records[@]}" -gt 0 ]; then log "isolation records: ${records[*]}"; else log "isolation records: none"; fi

if [ "$LIST" -eq 1 ]; then
  log "list only: nothing changed"
  exit 0
fi

# ── Remove ──────────────────────────────────────────────────────────────────
removed=()
errors=()
if [ "$have_table" -eq 1 ]; then
  if nft delete table "$TABLE_FAMILY" "$TABLE" 2>>"$LOG_FILE"; then
    removed+=("nftables table $TABLE_FAMILY $TABLE")
  else
    errors+=("nft delete table $TABLE_FAMILY $TABLE failed")
  fi
fi
if [ "${#errors[@]}" -eq 0 ]; then
  for f in "${records[@]+"${records[@]}"}"; do
    if mv -f -- "$f" "$f.breakglass-$STAMP"; then
      removed+=("moved $f aside to $f.breakglass-$STAMP")
    else
      errors+=("cannot move $f aside")
    fi
  done
fi
if [ "$restart_agent" -eq 1 ]; then
  if systemctl start "$SERVICE"; then log "started $SERVICE again"; else errors+=("cannot start $SERVICE"); fi
fi

for r in "${removed[@]+"${removed[@]}"}"; do log "removed: $r"; done
for e in "${errors[@]+"${errors[@]}"}"; do log "ERROR: $e"; done
summary="SecurityIQ isolation break-glass on $(hostname) by $WHO; reason: $REASON; removed: ${removed[*]:-nothing}"
if [ "${#errors[@]}" -gt 0 ]; then
  syslog err "$summary; errors: ${errors[*]}"
  log "FAILED; see $LOG_FILE"
  exit 1
fi
if [ "${#removed[@]}" -eq 0 ]; then
  syslog info "$summary"
  log "nothing to release"
  exit 0
fi
syslog warning "$summary"
log "released; the console still shows the host as isolated: reconcile it there. Log: $LOG_FILE"
exit 0
