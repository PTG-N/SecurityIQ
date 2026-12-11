#!/usr/bin/env bash
# shellcheck disable=SC2329  # cleanup, write_summary, stop_cleanly run from the EXIT trap
# linux-soak.sh — one-command Linux soak test of the SecurityIQ agent against
# devcp (TESTING.md, L-soak). The Linux twin of windows-soak.ps1.
#
#   sudo agent/securityiq-agent/cmd/devcp/scripts/linux-soak.sh [options]
#
# It:
#   1. checks that it runs as root;
#   2. builds securityiq-agent and devcp from this checkout into a new folder
#      /var/tmp/siq-run/<date-time>/bin (old binaries are never reused);
#   3. starts devcp in the background on free loopback ports;
#   4. reads the agent URL, the CA to pin and the enrolment token from
#      "devcp status -json";
#   5. starts the agent in the background with --ca and a new state folder
#      (the token only in that one process's environment);
#   6. waits for the enrolment and the first HELLO, loads the policy and
#      waits up to 90 s for every module to report healthy;
#   7. generates light activity (processes, files, DNS, HTTPS);
#   8. samples the agent's CPU (share of all cores) and RSS every 10 s;
#   9. writes summary.txt with PASS or FAIL against 2% CPU and 150 MB;
#  10. stops the agent and devcp cleanly (SIGINT), also after Ctrl+C or an
#      error (trap);
#  11. prints the one folder to send back.
#
# Options:
#   --minutes N    how long to sample (default 30, 1-1440)
#   --policy FILE  policy to load (default cmd/devcp/examples/test-policy.json)
#   --pilot        load cmd/devcp/examples/pilot-policy.json instead
#   --run-root DIR parent folder of the run (default /var/tmp/siq-run)
#   --noisy        also run a file flood for the whole sampling period
#   --stop-old     stop securityiq-agent / devcp processes left from an
#                  earlier run instead of refusing to start
#
# Needs: Go 1.24+ (PATH or /usr/local/go/bin), python3 (JSON), nft for the
# respond module. Nothing outside the run folder, /tmp/siq-soak-<time> and
# the agent's normal effects is changed. devcp is a TEST control plane.
set -euo pipefail

CPU_BUDGET=2.0
MEM_BUDGET_MB=150
SAMPLE_SECONDS=10

MINUTES=30
POLICY=""
PILOT=0
RUN_ROOT=/var/tmp/siq-run
NOISY=0
STOP_OLD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --minutes) MINUTES=${2:?--minutes needs a value}; shift 2 ;;
    --policy) POLICY=${2:?--policy needs a value}; shift 2 ;;
    --pilot) PILOT=1; shift ;;
    --run-root) RUN_ROOT=${2:?--run-root needs a value}; shift 2 ;;
    --noisy) NOISY=1; shift ;;
    --stop-old) STOP_OLD=1; shift ;;
    -h|--help) sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done
case "$MINUTES" in ''|*[!0-9]*) echo "--minutes must be a whole number" >&2; exit 2 ;; esac
if [ "$MINUTES" -lt 1 ] || [ "$MINUTES" -gt 1440 ]; then echo "--minutes must be 1-1440" >&2; exit 2; fi

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# ---- 1. Root? ---------------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  echo "This needs root (the agent reads every process, nftables and the audit sources)." >&2
  echo "Run the same command again with sudo in front." >&2
  exit 1
fi
command -v python3 >/dev/null 2>&1 || { echo "python3 is required (sudo apt install python3 / sudo dnf install python3)" >&2; exit 1; }

# ---- Paths -------------------------------------------------------------------
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MODULE_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd)           # agent/securityiq-agent
REPO_ROOT=$(cd "$MODULE_ROOT/../.." && pwd)
[ -f "$MODULE_ROOT/go.mod" ] || { echo "Cannot find go.mod in $MODULE_ROOT; run the script from inside the checkout." >&2; exit 1; }
if [ -z "$POLICY" ]; then
  if [ "$PILOT" -eq 1 ]; then POLICY=$MODULE_ROOT/cmd/devcp/examples/pilot-policy.json
  else POLICY=$MODULE_ROOT/cmd/devcp/examples/test-policy.json; fi
fi
[ -f "$POLICY" ] || { echo "policy file not found: $POLICY" >&2; exit 1; }
POLICY=$(cd "$(dirname "$POLICY")" && pwd)/$(basename "$POLICY")

STAMP=$(date +%Y%m%d-%H%M%S)
RUN=$RUN_ROOT/$STAMP
BIN=$RUN/bin
PRIVATE=$RUN/private          # keys and state: never send
OUT=$RUN/send-back            # the one folder to send back
CP_DIR=$PRIVATE/devcp-state
AGENT_STATE=$PRIVATE/agent-state
ACTIVITY=/tmp/siq-soak-$STAMP
install -d -m 0755 "$RUN_ROOT" "$RUN" "$BIN" "$OUT"
install -d -m 0700 "$PRIVATE" "$ACTIVITY"
AGENT=$BIN/securityiq-agent
DEVCP=$BIN/devcp
CSV=$OUT/usage.csv
SUMMARY=$OUT/summary.txt
exec > >(tee -a "$OUT/progress.txt") 2>&1

# ---- State that the trap cleans up -------------------------------------------
DEVCP_PID=""
AGENT_PID=""
SLEEPER_PID=""
NOISY_PID=""
FAILURE=""
COMPLETED=0
NOTES=()
COMMIT=unknown
GOVERSION=unknown
N_PROC=0 N_FILE=0 N_DNS=0 N_DNS_OK=0 N_HTTPS=0 N_HTTPS_OK=0 N_NOISY=0
STATUS_START=$OUT/devcp-status-start.json
STATUS_END=$OUT/devcp-status.json
CLEANED=0

devcp_status() { "$DEVCP" status -json -dir "$CP_DIR" 2>/dev/null; }
# json_get <file> <python expression on d>; prints "" on any error.
json_get() { python3 -I -c 'import json,sys
try:
    d=json.load(open(sys.argv[1])); v=eval(sys.argv[2], {"d": d})
    print("" if v is None else v)
except Exception:
    print("")' "$1" "$2"; }

stop_cleanly() { # pid name
  local pid=$1 name=$2 i
  [ -n "$pid" ] || return 0
  if ! kill -0 "$pid" 2>/dev/null; then
    local rc=0
    wait "$pid" 2>/dev/null || rc=$?
    say "$name had already stopped (exit code $rc)."
    NOTES+=("$name had already stopped (exit code $rc)")
    return 0
  fi
  say "Stopping $name (process $pid)..."
  kill -INT "$pid" 2>/dev/null || true
  for i in $(seq 1 60); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.5
  done
  if kill -0 "$pid" 2>/dev/null; then
    say "  $name did not stop within 30 s; forcing it."
    NOTES+=("$name did not stop within 30 s of SIGINT and was killed")
    kill -KILL "$pid" 2>/dev/null || true
  else
    say "  $name stopped."
  fi
  wait "$pid" 2>/dev/null || true
}

activity() { # tick
  local tick=$1 i f old new
  # Processes: one short-lived program, and a sleeper the next tick kills.
  /bin/true && N_PROC=$((N_PROC + 1))
  if [ -n "$SLEEPER_PID" ]; then kill "$SLEEPER_PID" 2>/dev/null || true; wait "$SLEEPER_PID" 2>/dev/null || true; fi
  sleep 60 & SLEEPER_PID=$!
  N_PROC=$((N_PROC + 1))
  # Files: create, append, rename and delete under the activity folder.
  for i in 0 1 2 3 4; do
    f=$ACTIVITY/file-$(( (tick * 5 + i) % 40 )).txt
    printf '%s tick %s\n' "$(date -Is)" "$tick" >> "$f" && N_FILE=$((N_FILE + 1))
  done
  old=$ACTIVITY/file-$(( (tick * 5) % 40 )).txt
  new=$ACTIVITY/renamed-$tick.txt
  if [ -f "$old" ]; then mv -f "$old" "$new" && N_FILE=$((N_FILE + 1)); fi
  for f in "$ACTIVITY"/renamed-*.txt; do
    [ -e "$f" ] || continue
    [ "$f" = "$new" ] && continue
    rm -f "$f" && N_FILE=$((N_FILE + 1))
  done
  # DNS: a few names every tick.
  for i in www.microsoft.com github.com example.com; do
    N_DNS=$((N_DNS + 1))
    if timeout 5 getent hosts "$i" >/dev/null 2>&1; then N_DNS_OK=$((N_DNS_OK + 1)); fi
  done
  # HTTPS: one request every third tick (works only with internet access).
  if [ $((tick % 3)) -eq 0 ] && command -v curl >/dev/null 2>&1; then
    N_HTTPS=$((N_HTTPS + 1))
    if curl -sS -o /dev/null -I --max-time 5 https://www.microsoft.com/ 2>/dev/null; then N_HTTPS_OK=$((N_HTTPS_OK + 1)); fi
  fi
}

write_summary() {
  local verdict=FAIL
  {
    echo "SecurityIQ Linux soak  $STAMP"
    awk -F, -v cpub="$CPU_BUDGET" -v memb="$MEM_BUDGET_MB" -v done="$COMPLETED" -v failed="${FAILURE:+1}" '
      NR > 1 { n++; c[n] = $3; r[n] = $4; cs += $3; if ($3 > cm) cm = $3; if ($4 > rm) rm = $4 }
      END {
        avg = (n > 0) ? cs / n : 0
        cpuok = (n > 0 && avg < cpub); memok = (n > 0 && rm < memb)
        v = (cpuok && memok && done == 1 && failed == "") ? "PASS" : "FAIL"
        printf "RESULT            %s\n", v
        printf "samples           %d\n", n
        printf "cpu avg           %.2f%% of all cores (budget %s%%)  %s\n", avg, cpub, cpuok ? "PASS" : "FAIL"
        printf "cpu max sample    %.2f%%\n", cm
        printf "rss max           %.2f MB (budget %s MB)  %s\n", rm, memb, memok ? "PASS" : "FAIL"
        if (n >= 12) {
          q = int(n / 4); f = 0; l = 0
          for (i = 1; i <= q; i++) { f += r[i]; l += r[n - q + i] }
          printf "rss trend         first quarter avg %.2f MB, last quarter avg %.2f MB\n", f / q, l / q
        }
      }' "$CSV" 2>/dev/null || echo "RESULT            FAIL"
    # shellcheck source=/dev/null
    echo "machine           $(hostname), $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-linux}"), kernel $(uname -r), $(nproc) CPUs, $(awk '/MemTotal/ {printf "%.1f GB", $2/1048576}' /proc/meminfo)"
    echo "commit            $COMMIT"
    echo "go                $GOVERSION"
    echo "policy            $POLICY"
    echo "planned           $MINUTES min, sample every $SAMPLE_SECONDS s; noisy file flood: $NOISY"
    echo "completed         $COMPLETED"
    echo "activity          $N_PROC processes, $N_FILE file operations, DNS $N_DNS_OK/$N_DNS, HTTPS $N_HTTPS_OK/$N_HTTPS, noisy file operations $N_NOISY"
    [ -z "$FAILURE" ] || echo "ERROR             $FAILURE"
    for n in "${NOTES[@]+"${NOTES[@]}"}"; do echo "note              $n"; done
    for pair in "start:$STATUS_START" "end:$STATUS_END"; do
      local label=${pair%%:*} file=${pair#*:}
      if [ ! -s "$file" ]; then echo "modules ($label)   (no status from devcp)"; continue; fi
      python3 -I - "$file" "$label" <<'PY' || true
import json, sys
d = json.load(open(sys.argv[1])); label = sys.argv[2]
for dev in d.get("devices") or []:
    mods = ", ".join(f"{k}={v}" for k, v in sorted((dev.get("modules") or {}).items()))
    print(f"modules ({label})   {mods}")
    for k, v in sorted((dev.get("module_detail") or {}).items()):
        print(f"  {k}: {v}")
    print(f"agent self-report cpu {dev.get('cpu_percent', 0):.2f}%, rss {dev.get('rss_mb', 0):.2f} MB, "
          f"spool {dev.get('spool_depth', 0)}, last seen {dev.get('last_seen_ago_seconds', 0):.0f} s ago")
if label == "end":
    print(f"events at devcp   {d.get('events_total', 0)}")
    for k, v in sorted((d.get("events_by_type") or {}).items()):
        print(f"  {k:<22} {v}")
    for k, v in sorted((d.get("command_results_by_status") or {}).items()):
        print(f"  command results {k:<12} {v}")
PY
    done
  } > "$SUMMARY"
  verdict=$(awk 'NR==2 {print $2}' "$SUMMARY")
  echo
  cat "$SUMMARY"
  [ "$verdict" = PASS ]
}

cleanup() {
  local rc=$?
  [ "$CLEANED" -eq 0 ] || return 0
  CLEANED=1
  trap - EXIT INT TERM
  echo
  if [ "$COMPLETED" -ne 1 ] && [ -z "$FAILURE" ]; then
    FAILURE="stopped early (Ctrl+C or signal, exit $rc)"
    say "Stopped early; cleaning up."
  fi
  if [ -n "$NOISY_PID" ]; then
    touch "$ACTIVITY/noisy.stop"
    wait "$NOISY_PID" 2>/dev/null || true
    N_NOISY=$(cat "$ACTIVITY/noisy.count" 2>/dev/null || echo 0)
  fi
  if [ -n "$SLEEPER_PID" ]; then kill "$SLEEPER_PID" 2>/dev/null || true; wait "$SLEEPER_PID" 2>/dev/null || true; fi
  local end_devices=""
  if [ -n "$DEVCP_PID" ] && kill -0 "$DEVCP_PID" 2>/dev/null; then
    # Last status before the agent stops: module health as it ran.
    end_devices=$PRIVATE/status-before-stop.json
    devcp_status > "$end_devices" || true
  fi
  stop_cleanly "$AGENT_PID" "the agent"
  if [ -n "$DEVCP_PID" ] && kill -0 "$DEVCP_PID" 2>/dev/null; then
    sleep 2
    if devcp_status > "$PRIVATE/status-after.json"; then
      # Event counts after the agent's final upload, devices as they ran.
      python3 -I - "$PRIVATE/status-after.json" "$end_devices" "$STATUS_END" <<'PY' || true
import json, sys
after = json.load(open(sys.argv[1]))
try:
    before = json.load(open(sys.argv[2])); after["devices"] = before.get("devices", after.get("devices"))
except Exception:
    pass
after.pop("enrolment_token", None)   # never in the send-back folder
json.dump(after, open(sys.argv[3], "w"), indent=2)
PY
    fi
    "$DEVCP" events -n 300 -dir "$CP_DIR" > "$OUT/events-last-300.txt" 2>&1 || true
    "$DEVCP" results -n 0 -dir "$CP_DIR" > "$OUT/results.txt" 2>&1 || true
  fi
  stop_cleanly "$DEVCP_PID" "devcp"
  # devcp prints enrolment tokens in its log: not in the send-back folder.
  for f in "$OUT/devcp.log" "$OUT/devcp.err.log"; do
    if [ -f "$f" ]; then sed -i -E -e 's/([Tt]oken[^:]*: *)[^ ]+/\1<redacted>/g' -e '/enrolment token \(/{n;s/[^ ]+$/<redacted>/;}' "$f" || true; fi
  done
  rm -rf "$ACTIVITY"
  local exit_code=1
  if write_summary; then exit_code=0; fi
  # Readable by the person who ran sudo, so they can zip it.
  if [ -n "${SUDO_UID:-}" ]; then chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT" 2>/dev/null || true; fi
  echo
  echo "Send back this one folder (zip it). It holds no keys:"
  echo "    $OUT"
  exit "$exit_code"
}
trap cleanup EXIT
# set -e stops on an unexpected failure: name the line in the summary.
trap 'FAILURE=${FAILURE:-"unexpected error at line $LINENO (see progress.txt)"}' ERR
trap 'FAILURE="stopped early (Ctrl+C)"; exit 130' INT
trap 'FAILURE="stopped early (SIGTERM)"; exit 143' TERM

fail() { FAILURE=$*; echo; echo "ERROR: $*" >&2; exit 1; }

# ---- Earlier runs still going? -----------------------------------------------
old=$(pgrep -x 'securityiq-agen|devcp' 2>/dev/null || true)
old="$old $(pgrep -f '/securityiq-agent serve' 2>/dev/null || true)"
old=$(echo "$old" | tr ' ' '\n' | sed '/^$/d' | sort -u | tr '\n' ' ')
if [ -n "${old// /}" ]; then
  for p in $old; do say "Still running from an earlier run: $(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) (process $p)"; done
  if [ "$STOP_OLD" -ne 1 ]; then
    fail "Programs from an earlier run (or the installed agent) are still running. Stop them, or run again with --stop-old."
  fi
  for p in $old; do kill -INT "$p" 2>/dev/null || true; done
  sleep 3
  for p in $old; do kill -KILL "$p" 2>/dev/null || true; done
fi
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet securityiq-agent.service 2>/dev/null; then
  fail "securityiq-agent.service is running. Stop it first (sudo systemctl stop securityiq-agent): two agents would fight over netlink and nftables."
fi

# ---- 2. Build ----------------------------------------------------------------
GO=$(command -v go || true)
[ -n "$GO" ] || { [ -x /usr/local/go/bin/go ] && GO=/usr/local/go/bin/go; } || true
[ -n "$GO" ] || fail "Go is not on root's PATH. Install Go 1.24 or later (go.dev), or run: sudo env PATH=\"\$PATH\" $0"
GOVERSION=$("$GO" version)
if command -v git >/dev/null 2>&1; then
  rev=$(git -c safe.directory='*' -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)
  branch=$(git -c safe.directory='*' -C "$REPO_ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
  if [ -n "$rev" ]; then
    COMMIT="$rev ($branch)"
    if [ -n "$(git -c safe.directory='*' -C "$REPO_ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]; then COMMIT="$COMMIT with local changes"; fi
  fi
else
  COMMIT="unknown (git not found)"
fi
say "Run folder: $RUN"
say "Commit: $COMMIT"
say "Building into $BIN ..."
# -buildvcs=false: the checkout may belong to the normal user, and go would
# call git on it. A root-owned build cache in the run folder keeps the
# user's cache untouched. The agent and devcp are standard library only, so
# no module download is needed (offline VMs work).
export GOCACHE=$PRIVATE/go-cache GOFLAGS=-buildvcs=false CGO_ENABLED=0
(cd "$MODULE_ROOT" && "$GO" build -o "$AGENT" ./cmd/agent) > "$OUT/build.log" 2>&1 || fail "go build of the agent failed; see $OUT/build.log"
(cd "$MODULE_ROOT" && "$GO" build -o "$DEVCP" ./cmd/devcp) >> "$OUT/build.log" 2>&1 || fail "go build of devcp failed; see $OUT/build.log"
cp -R "$MODULE_ROOT/rules" "$BIN/rules"
cp "$POLICY" "$OUT/policy.json"
echo "$COMMIT" > "$OUT/commit.txt"
say "Build done."

# ---- 3. devcp ------------------------------------------------------------------
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'; }
AGENT_PORT=$(free_port)
ADMIN_PORT=$(free_port)
while [ "$ADMIN_PORT" = "$AGENT_PORT" ]; do ADMIN_PORT=$(free_port); done
say "Starting devcp (agent port $AGENT_PORT, admin port $ADMIN_PORT) ..."
(cd "$PRIVATE" && exec "$DEVCP" serve -dir "$CP_DIR" -addr "127.0.0.1:$AGENT_PORT" -admin-addr "127.0.0.1:$ADMIN_PORT") \
  > "$OUT/devcp.log" 2> "$OUT/devcp.err.log" &
DEVCP_PID=$!

# ---- 4. URL, CA and token from devcp ---------------------------------------------
deadline=$((SECONDS + 60))
until devcp_status > "$PRIVATE/status.json" && [ -n "$(json_get "$PRIVATE/status.json" 'd["agent_url"]')" ]; do
  kill -0 "$DEVCP_PID" 2>/dev/null || fail "devcp stopped at start; see devcp.log and devcp.err.log in $OUT"
  [ "$SECONDS" -lt "$deadline" ] || fail "devcp did not answer within 60 s; see devcp.log in $OUT"
  sleep 0.5
done
AGENT_URL=$(json_get "$PRIVATE/status.json" 'd["agent_url"]')
CA_PATH=$(json_get "$PRIVATE/status.json" 'd["ca_path"]')
say "devcp is up: $AGENT_URL, CA $CA_PATH"

# ---- 5. Agent ------------------------------------------------------------------
say "Starting the agent ..."
install -d -m 0700 "$AGENT_STATE"
TOKEN=$(json_get "$PRIVATE/status.json" 'd["enrolment_token"]')
(cd "$BIN" && SECURITYIQ_ENROLMENT_SECRET=$TOKEN exec "$AGENT" serve --server "$AGENT_URL" --ca "$CA_PATH" \
  --state "$AGENT_STATE" --rules "$BIN/rules/baseline.json") > "$OUT/agent.out.log" 2> "$OUT/agent.log" &
AGENT_PID=$!
unset TOKEN

# ---- 6. Enrol, HELLO, policy, health -------------------------------------------
deadline=$((SECONDS + 120))
while :; do
  kill -0 "$AGENT_PID" 2>/dev/null || fail "the agent stopped at start; see agent.log in $OUT"
  [ "$SECONDS" -lt "$deadline" ] || fail "the agent did not enrol and say HELLO within 2 minutes; see agent.log and devcp.log in $OUT"
  sleep 2
  devcp_status > "$PRIVATE/status.json" || continue
  ready=$(json_get "$PRIVATE/status.json" '"yes" if d["devices"] and d["devices"][0]["last_seen_ago_seconds"] < 60 and d["devices"][0].get("modules") else ""')
  [ -z "$ready" ] || break
done
say "Agent enrolled as $(json_get "$PRIVATE/status.json" 'd["devices"][0]["device_id"]') ($(json_get "$PRIVATE/status.json" 'd["devices"][0]["hostname"]'), agent $(json_get "$PRIVATE/status.json" 'd["devices"][0]["agent_version"]'))."
say "Loading the policy $(basename "$POLICY") ..."
if "$DEVCP" policy first "$POLICY" -wait 120 -dir "$CP_DIR" > "$OUT/policy-result.txt" 2>&1; then :; else
  NOTES+=("the policy was not applied by every module (see policy-result.txt)")
fi
sed 's/^/  /' "$OUT/policy-result.txt"
deadline=$((SECONDS + 90))
while :; do
  bad=""
  if devcp_status > "$PRIVATE/status.json"; then
    cp "$PRIVATE/status.json" "$STATUS_START"
    bad=$(json_get "$PRIVATE/status.json" '", ".join(k+"="+v for k,v in sorted(d["devices"][0]["modules"].items()) if v != "healthy") if d["devices"] else "no device"')
    if [ -z "$bad" ]; then say "  every module is healthy."; break; fi
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    say "  not healthy after 90 s: ${bad:-no status} (continuing; this goes in the summary)"
    NOTES+=("not healthy 90 s after the policy: ${bad:-no status}")
    break
  fi
  sleep 5
done
# The start status must not carry the token into send-back.
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d.pop("enrolment_token",None); json.dump(d,open(sys.argv[1],"w"),indent=2)' "$STATUS_START" 2>/dev/null || true

# ---- 7 and 8. Activity and sampling --------------------------------------------
if [ "$NOISY" -eq 1 ]; then
  mkdir -p "$ACTIVITY/noisy"
  (
    n=0
    while [ ! -e "$ACTIVITY/noisy.stop" ]; do
      for i in $(seq 0 199); do
        f=$ACTIVITY/noisy/n$((i % 50)).tmp
        head -c 256 /dev/zero > "$f"; rm -f "$f"
        n=$((n + 2))
      done
      echo "$n" > "$ACTIVITY/noisy.count"
    done
  ) &
  NOISY_PID=$!
  say "Noisy file flood started."
fi
echo "time,elapsed_s,cpu_pct_all_cores,rss_mb,threads,fds" > "$CSV"
NCPU=$(nproc)
HZ=$(getconf CLK_TCK)
TICKS=$((MINUTES * 60 / SAMPLE_SECONDS))
say "Sampling for $MINUTES minutes ($TICKS samples, every $SAMPLE_SECONDS s). Ctrl+C stops early and still cleans up."
cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$AGENT_PID/stat" 2>/dev/null; }
start_ns=$(date +%s%N)
prev_cpu=$(cpu_ticks)
prev_ns=$start_ns
for tick in $(seq 1 "$TICKS"); do
  activity "$tick"
  now_ns=$(date +%s%N)
  wait_ms=$(( (tick * SAMPLE_SECONDS * 1000) - (now_ns - start_ns) / 1000000 ))
  if [ "$wait_ms" -gt 0 ]; then sleep "$(awk -v m="$wait_ms" 'BEGIN { printf "%.3f", m / 1000 }')"; fi
  kill -0 "$AGENT_PID" 2>/dev/null || fail "the agent stopped during the soak; see agent.log in $OUT"
  cpu=$(cpu_ticks)
  [ -n "$cpu" ] || fail "cannot read /proc/$AGENT_PID/stat"
  now_ns=$(date +%s%N)
  rss_kb=$(awk '/^VmRSS:/ { print $2 }' "/proc/$AGENT_PID/status")
  threads=$(awk '/^Threads:/ { print $2 }' "/proc/$AGENT_PID/status")
  fds=$(find "/proc/$AGENT_PID/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
  row=$(awk -v c="$cpu" -v pc="$prev_cpu" -v hz="$HZ" -v ns="$now_ns" -v pns="$prev_ns" -v s0="$start_ns" \
            -v ncpu="$NCPU" -v rss="$rss_kb" 'BEGIN {
          wall = (ns - pns) / 1e9; pct = (wall > 0) ? 100 * (c - pc) / hz / wall / ncpu : 0
          printf "%d,%.2f,%.2f", (ns - s0) / 1e9, pct, rss / 1024 }')
  echo "$(date +%Y-%m-%dT%H:%M:%S),$row,$threads,$fds" >> "$CSV"
  prev_cpu=$cpu
  prev_ns=$now_ns
  if [ "$tick" -eq 1 ] || [ $((tick % 30)) -eq 0 ]; then
    say "  sample $tick/$TICKS  cpu $(echo "$row" | cut -d, -f2)%  rss $(echo "$row" | cut -d, -f3) MB"
  fi
done
COMPLETED=1
exit 0
