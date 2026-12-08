#!/usr/bin/env bash
#
# AWX / remediation demo.
#
#   ./scripts/demo-remediation.sh
#
# Shows BOTH paths: a remediation that works, and one that fails. The failure
# path is the point — a platform that can only demonstrate success is not
# demonstrating control.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

API="${API:-http://localhost:8000}"
DEVICE="${DEVICE:-WAZUH-001}"
step() { printf '\n\033[1m▸ %s\033[0m\n' "$1"; }
jq_() { python3 -c "import sys,json;d=json.load(sys.stdin);$1" 2>/dev/null; }
tok() { curl -s -X POST "$API/api/v1/auth/dev-login" -H 'Content-Type: application/json' \
        -d "{\"email\":\"$1\"}" | jq_ "print(d['token'])"; }

ANALYST=$(tok analyst@securityiq.dev)
CISO=$(tok ciso@securityiq.dev)
EPSEC=$(tok endpoint@securityiq.dev)
ADMIN=$(tok admin@securityiq.dev)

step "0 · The action catalogue is a CLOSED SET"
curl -s "$API/api/v1/response/catalogue" -H "Authorization: Bearer $ANALYST" | jq_ "
print(f\"   {len(d['items'])} typed actions. No arbitrary command execution exists.\")
for a in d['items'][:6]:
    print(f\"     {a['type']:22} {a['mode']:16} reversible={str(a['reversible']):5} radius={a['blastRadius']}\")"
echo "   ..."
echo -n "   attempting RUN_COMMAND: "
curl -s -X POST "$API/api/v1/response/actions" -H "Authorization: Bearer $ANALYST" \
  -H 'Content-Type: application/json' \
  -d "{\"actionType\":\"RUN_COMMAND\",\"targetId\":\"$DEVICE\",\"parameters\":{\"cmd\":\"whoami\"}}" \
  | jq_ "print(str(d.get('detail'))[:78])"

step "1 · AWX job templates and the execution allow-list"
curl -s "$API/api/v1/response/job-templates" -H "Authorization: Bearer $ADMIN" | jq_ "
for t in d['items']:
    mark = 'ALLOWED' if t['allowed'] else 'blocked'
    print(f\"   id={t['id']:<4} {t['name'][:36]:38} {mark}\")
print(f\"   allow-list: {d['allowList']}\")"
echo "   Note 'DANGEROUS shell runner' exists in AWX but is NOT allow-listed."

run_action() { # run_action <TYPE> <label> [params-json]
  local TYPE="$1" LABEL="$2" PARAMS="${3:-EMPTY}"
  [ "$PARAMS" = "EMPTY" ] && PARAMS='{}' 
  step "$LABEL"
  local KEY RESP
  RESP=$(curl -s -X POST "$API/api/v1/response/actions" -H "Authorization: Bearer $ANALYST" \
    -H 'Content-Type: application/json' \
    -d "{\"actionType\":\"$TYPE\",\"targetId\":\"$DEVICE\",\"automationLevel\":\"one_click_approve\",\"parameters\":$PARAMS}")
  KEY=$(echo "$RESP" | jq_ "print(d.get('actionKey',''))")
  if [ -z "$KEY" ]; then
    echo "   refused: $(echo "$RESP" | jq_ "print(str(d.get('detail'))[:74])")"
    return
  fi
  echo "   proposed  $KEY  ($TYPE)"

  curl -s -X POST "$API/api/v1/response/actions/$KEY/approve" -H "Authorization: Bearer $CISO" >/dev/null
  echo "   approved  by CISO — the proposer cannot approve their own action"

  curl -s -X POST "$API/api/v1/response/actions/$KEY/execute" -H "Authorization: Bearer $EPSEC" | jq_ "
a=d.get('action',{}); x=d.get('dispatch',{})
print(f\"   executed  status={a.get('status')}  dispatched={x.get('dispatched')}  ref={x.get('reference')}\")
print(f\"             {x.get('detail','')[:76]}\")"

  echo "   ── AWX accepted the job. That is NOT the same as the job working. ──"
  curl -s -X POST "$API/api/v1/response/reconcile" -H "Authorization: Bearer $EPSEC" >/dev/null
  sleep 1
  curl -s "$API/api/v1/response/actions" -H "Authorization: Bearer $ANALYST" | jq_ "
a=[x for x in d['items'] if x['actionKey']=='$KEY']
if a:
    o=a[0].get('outcome') or {}
    print(f\"   RECONCILED status={a[0]['status'].upper()}  awx job={o.get('jobStatus')}\")
    print(f\"             hosts={o.get('hostSummary')}\")
    print(f\"             {str(o.get('detail',''))[:78]}\")"
}

run_action ENABLE_FIREWALL "2 · A remediation that SUCCEEDS (AWX template 42)"
run_action RESTORE_CONFIGURATION "3 · A remediation that FAILS (AWX template 43 - host unreachable)" '{"baselineRef":"CIS-Windows-11-v2.0"}' 

step "4 · Why this matters"
cat <<'NOTE'
   AWX returns HTTP 201 when it ACCEPTS a job, not when the job succeeds.
   A platform that treats acceptance as completion will report remediations
   that never happened — and a compliance report built on that is wrong exactly
   when it matters most.

   SecurityIQ moves a dispatched action to EXECUTING, then resolves it to
   COMPLETED or FAILED from the real job outcome. The failed action above is
   recorded as evidence, not discarded.
NOTE

step "5 · Evidence and audit"
curl -s "$API/api/v1/admin/audit?limit=6" -H "Authorization: Bearer $CISO" | jq_ "
[print(f\"   {a['sequence']:>4} {a['action']:32} {a['target_type']}/{str(a['target_id'])[:18]}\") for a in d['items'][:6]]"
curl -s "$API/api/v1/admin/audit/verify" -H "Authorization: Bearer $CISO" | jq_ "
print(f\"   chain valid={d['valid']} records={d['records']}\")"

printf '\n   Console: \033[36mhttp://localhost:3100/cases\033[0m\n\n'
