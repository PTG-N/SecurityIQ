#!/usr/bin/env bash
#
# SCENARIO 1 — end-to-end remediation and validation loop.
#
#   Endpoint → Wazuh evidence → D1 identity → vulnerability → D5 risk
#     → policy → AWX remediation → GVM rescan → validation → risk reduction
#
# Runs against whatever WAZUH_API_URL / GVM_API_URL / AWX_API_URL point at.
# With tools/mock-externals running, this is CONTRACT-MOCK VERIFIED.
# Against real systems it is REAL INTEGRATION VERIFIED. The script does not
# know the difference and deliberately prints which URLs it used.
set -euo pipefail

API="${API:-http://localhost:8000}"

# ── Repeatability ───────────────────────────────────────────────────────────
# The scenario is stateful ON PURPOSE: once CVE-2026-1842 is resolved it stays
# resolved, and a second run correctly finds nothing left to fix. That is the
# system being honest, but it makes a poor second demo.
#
# --fresh clears the vulnerability/scan state and tells the mock to forget which
# hosts it has "remediated", so the story starts from the beginning again.
if [ "${1:-}" = "--fresh" ]; then
  echo "Resetting scenario state (vulnerabilities, scans, response actions, mock memory)..."
  docker exec securityiq-postgres psql -U postgres -d securityiq -q -c \
    "DELETE FROM decision_gate_evaluation; DELETE FROM response_action;
     DELETE FROM vulnerability; DELETE FROM scan_request;" >/dev/null 2>&1 \
    || echo "  (could not reach postgres — continuing with existing state)"
  curl -s http://localhost:8013/reset >/dev/null 2>&1 \
    || echo "  (mock control port unavailable — continuing)"
fi
step() { printf '\n\033[1m── %s\033[0m\n' "$1"; }
jq_() { python3 -c "import sys,json;d=json.load(sys.stdin);$1"; }

token() {
  curl -s -X POST "$API/api/v1/auth/dev-login" -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1\"}" | jq_ "print(d['token'])"
}

ADMIN=$(token admin@securityiq.dev)
EPSEC=$(token endpoint@securityiq.dev)
ANALYST=$(token analyst@securityiq.dev)
CISO=$(token ciso@securityiq.dev)

step "0 · Integration endpoints in use"
curl -s "$API/api/v1/integrations/health" -H "Authorization: Bearer $ADMIN" | jq_ "
[print(f\"   {h['metadata']['name'][:30]:32} {h['health']:14} {h['detail'][:50]}\") for h in d]"

step "1 · External evidence → SecurityIQ D1"
for c in wazuh awx gvm; do
  curl -s -X POST "$API/api/v1/integrations/$c/sync" -H "Authorization: Bearer $ADMIN" | jq_ "
print(f\"   {'$c':6} collected={d['collected']} landed={d['landed']} endpoints={len(d['endpointsTouched'])}\")"
done

DEVICE="${DEVICE:-WAZUH-001}"
curl -s "$API/api/v1/endpoints/$DEVICE" -H "Authorization: Bearer $EPSEC" | jq_ "
e=d['endpoint']
print(f\"   {e['deviceId']}  {e['hostname']}  confidence={e['identityConfidence']} {e['confidenceBand']}\")
print(f\"   corroborating sources: {e['confidenceBreakdown'].get('sourceCount','?')}  (one source alone caps consistency at 60)\")"

step "2 · Vulnerability findings"
curl -s "$API/api/v1/vulnerability?deviceId=$DEVICE" -H "Authorization: Bearer $EPSEC" | jq_ "
[print(f\"   {v['severity']:8} CVSS {v['cvss']:>4}  {(v['cve'] or v['name'])[:28]:30} {v['status']:18} src={v['sourceSystem']}\") for v in d['items'][:6]]
print(f\"   {len(d['items'])} finding(s)\")"

step "3 · Baseline GVM scan"
SCAN=$(curl -s -X POST "$API/api/v1/vulnerability/scans" -H "Authorization: Bearer $EPSEC" \
  -H 'Content-Type: application/json' -d "{\"deviceId\":\"$DEVICE\",\"scanProfile\":\"full_and_fast\"}" \
  | jq_ "print(d['requestKey'])")
echo "   scan request $SCAN"
curl -s -X POST "$API/api/v1/vulnerability/scans/$SCAN/start" -H "Authorization: Bearer $EPSEC" | jq_ "
print(f\"   status={d['status']} task={d.get('externalTaskId')}\")"
curl -s -X POST "$API/api/v1/vulnerability/scans/$SCAN/poll" -H "Authorization: Bearer $EPSEC" | jq_ "
print(f\"   progress={d['progress']}% findings ingested={d['ingested']} scan status={d['request']['status']}\")"

step "4 · D5 risk BEFORE remediation"
RISK_BEFORE=$(curl -s -X POST "$API/api/v1/risk/assess/$DEVICE" -H "Authorization: Bearer $EPSEC")
echo "$RISK_BEFORE" | jq_ "
b=d['scoreBreakdown']
print(f\"   {d['caseKey']} inherent={d['inherentScore']} residual={d['residualScore']} {d['band']} {d['priority']}\")
[print(f\"     {x['label']:26} {x['score']}\") for x in b['contributions']]
[print(f\"     vuln driver: {(v['cve'] or v['name'])[:26]:28} CVSS {v['cvss']} (scan {v['scanAgeHours']}h old)\") for v in b.get('vulnerabilityDrivers',[])[:3]]"
BEFORE=$(echo "$RISK_BEFORE" | jq_ "print(d['residualScore'])")

step "5 · Policy-gated remediation via AWX"
ACTION=$(curl -s -X POST "$API/api/v1/response/actions" -H "Authorization: Bearer $ANALYST" \
  -H 'Content-Type: application/json' \
  -d "{\"actionType\":\"ENABLE_FIREWALL\",\"targetId\":\"$DEVICE\",\"automationLevel\":\"one_click_approve\"}" \
  | jq_ "print(d['actionKey'])")
echo "   proposed $ACTION"
curl -s "$API/api/v1/response/actions/$ACTION/preflight" -H "Authorization: Bearer $ANALYST" | jq_ "
x=d['decision']
print(f\"   gates allowed={x['allowed']}\")
[print(f\"     {'PASS ' if r['passed'] else 'BLOCK'} {r['gate']}\") for r in x['results'] if not r['passed']][:3]"
curl -s -X POST "$API/api/v1/response/actions/$ACTION/approve" -H "Authorization: Bearer $CISO" >/dev/null
echo "   approved by CISO (author cannot approve their own action)"
# Executed by Endpoint Security, which holds response:execute. The proposer,
# the approver and the executor are three different identities.
curl -s -X POST "$API/api/v1/response/actions/$ACTION/execute" -H "Authorization: Bearer $EPSEC" | jq_ "
a=d.get('action',{}); x=d.get('dispatch',{})
print(f\"   status={a.get('status')} dispatched={x.get('dispatched')} target={x.get('target')} ref={x.get('reference')}\")
print(f\"   {x.get('detail','')[:88]}\")" || echo "   execute blocked by gates (see above)"

step "6 · GVM rescan to VALIDATE"
# Pick the HIGHEST-SEVERITY unresolved GVM finding. Validating an arbitrary
# open finding tells you nothing about whether the remediation worked.
FINDING=$(curl -s "$API/api/v1/vulnerability?deviceId=$DEVICE" -H "Authorization: Bearer $EPSEC" | jq_ "
gvm=sorted([v for v in d['items'] if v['sourceSystem']=='gvm' and v['status']!='resolved'],
           key=lambda v: -float(v['cvss']))
print(gvm[0]['findingKey'] if gvm else '')
")
FINDING_NAME=$(curl -s "$API/api/v1/vulnerability?deviceId=$DEVICE" -H "Authorization: Bearer $EPSEC" | jq_ "
gvm=sorted([v for v in d['items'] if v['sourceSystem']=='gvm' and v['status']!='resolved'],
           key=lambda v: -float(v['cvss']))
print((gvm[0]['cve'] or gvm[0]['name']) if gvm else 'none')
")
[ -n "$FINDING" ] && echo "   validating: $FINDING_NAME"
if [ -n "$FINDING" ]; then
  RESCAN=$(curl -s -X POST "$API/api/v1/vulnerability/scans" -H "Authorization: Bearer $EPSEC" \
    -H 'Content-Type: application/json' \
    -d "{\"deviceId\":\"$DEVICE\",\"purpose\":\"validation\",\"validatesFindingKey\":\"$FINDING\"}" \
    | jq_ "print(d['requestKey'])")
  curl -s -X POST "$API/api/v1/vulnerability/scans/$RESCAN/start" -H "Authorization: Bearer $EPSEC" >/dev/null
  curl -s -X POST "$API/api/v1/vulnerability/scans/$RESCAN/poll" -H "Authorization: Bearer $EPSEC" | jq_ "
v=d.get('validation')
print(f\"   rescan {d['request']['requestKey']} findings={d['request']['findingsCount']}\")
print(f\"   VALIDATION: {'PASSED' if v and v['validated'] else 'FAILED'} — {v['detail'] if v else 'no validation performed'}\")"
else
  echo "   no open GVM finding to validate"
fi

step "7 · D5 risk AFTER validated remediation"
curl -s -X POST "$API/api/v1/risk/assess/$DEVICE" -H "Authorization: Bearer $EPSEC" | jq_ "
print(f\"   {d['caseKey']} inherent={d['inherentScore']} residual={d['residualScore']} {d['band']} {d['priority']}\")
after=float(d['residualScore']); before=float('$BEFORE')
delta = before - after
print(f\"   residual BEFORE {before}  →  AFTER {after}   ({'reduced by %.1f' % delta if delta>0 else 'unchanged' if delta==0 else 'increased by %.1f' % -delta})\")"

step "8 · Audit trail"
curl -s "$API/api/v1/admin/audit?limit=8" -H "Authorization: Bearer $CISO" | jq_ "
[print(f\"   {a['sequence']:>4} {a['action']:34} {a['target_type']}/{str(a['target_id'])[:20]}\") for a in d['items'][:8]]"
curl -s "$API/api/v1/admin/audit/verify" -H "Authorization: Bearer $CISO" | jq_ "
print(f\"   chain valid={d['valid']} records={d['records']}\")"

printf '\n\033[1mScenario complete.\033[0m Verified against: %s\n' "${WAZUH_API_URL:-<unset>}, ${GVM_API_URL:-<unset>}, ${AWX_API_URL:-<unset>}"
