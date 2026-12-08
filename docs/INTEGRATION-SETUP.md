# Connecting Wazuh, GVM and AWX

Exact commands to attach SecurityIQ to the three external engines.

**Verification status vocabulary used throughout this repo:**

| Term | Meaning |
|---|---|
| **PASSING CODE TEST** | Unit/integration test passes. Proves SecurityIQ's own logic. |
| **CONTRACT-MOCK VERIFIED** | End-to-end run against `tools/mock-externals`, which implements the API shapes. Proves adapters, mapping, orchestration and validation. |
| **REAL INTEGRATION VERIFIED** | Executed against a real deployment. **Nothing in this repo currently holds this status.** |

---

## 1. Wazuh

### Create the read-only API user

```bash
curl -k -u wazuh-wui:<admin-pw> -X POST "https://wazuh-manager:55000/security/users" -H 'Content-Type: application/json' -d '{"username":"securityiq-readonly","password":"<generated>"}'
```

Assign a policy granting **only** `agent:read`, `syscollector:read`, `syscheck:read`, `sca:read`, `vulnerability:read`. Do not grant `active-response:command` — SecurityIQ delegates enforcement to AWX, not to Wazuh.

### Configure and test

```bash
export WAZUH_API_URL=https://wazuh-manager.corp.internal:55000 WAZUH_API_USER=securityiq-readonly WAZUH_API_PASSWORD='<pw>'
```

```bash
curl -s "$API/api/v1/integrations/health" -H "Authorization: Bearer $TOKEN"
```

```bash
curl -s -X POST "$API/api/v1/integrations/wazuh/sync" -H "Authorization: Bearer $TOKEN"
```

**What lands:** agents → `endpoint`; syscollector → `posture_snapshot` + `evidence`; SCA → `rule_result`; vulnerability detector → `vulnerability`; FIM → `evidence`; alerts → `detection` (indexer only).

---

## 2. GVM / Greenbone

### Bundled Greenbone Community Edition stack (recommended)

The repository's Community Edition stack includes the GMP adapter. It mounts
gvmd's local Unix socket and is configured from SecurityIQ's root `.env`.
Start the whole stack from the repository root:

```bash
docker compose -f greenbone/compose.yaml up -d --build
```

Set `GREENBONE_ADAPTER_URL=http://127.0.0.1:18081` and `GVM_USERNAME` /
`GVM_PASSWORD` in the root `.env`. Verify both the adapter and GMP socket
before using SecurityIQ:

```bash
curl http://127.0.0.1:18081/health
curl http://127.0.0.1:18081/gmp/resources
```

`greenbone/compose.adapter.yaml` remains available only when attaching the
adapter to an already-running external Greenbone Compose project whose socket
volume is named by `GREENBONE_GVMD_SOCKET_VOLUME`; do not run it alongside the
bundled stack because both publish port 18081.

### Create the scan account and credential

```bash
gvmd --create-user=securityiq-scan --new-password='<generated>'
```

Create the scan credential **inside GVM** and note its UUID — SecurityIQ references it and never receives it:

```bash
gvm-cli socket --xml '<create_credential><name>securityiq-scan-cred</name><login>scanuser</login><key><private>...</private></key></create_credential>'
```

```bash
export GVM_API_URL=https://gvm.corp.internal:9390 GVM_USERNAME=securityiq-scan GVM_PASSWORD='<pw>' GVM_DEFAULT_CREDENTIAL_REF='<credential-uuid>'
```

### Run the scan lifecycle

```bash
curl -s -X POST "$API/api/v1/vulnerability/scans" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"deviceId":"WAZUH-001","scanProfile":"full_and_fast"}'
```

```bash
curl -s -X POST "$API/api/v1/vulnerability/scans/$SCAN_KEY/start" -H "Authorization: Bearer $TOKEN"
```

```bash
curl -s -X POST "$API/api/v1/vulnerability/scans/$SCAN_KEY/poll" -H "Authorization: Bearer $TOKEN"
```

Poll until `progress: 100`. A real `full_and_fast` scan takes 10–45 minutes; the mock completes on first poll.

---

## 3. Ansible AWX

### Create the scoped token

In AWX: create user `securityiq`, grant **Execute** on the specific job templates only, then create a token.

```bash
export AWX_API_URL=https://awx.corp.internal AWX_TOKEN='<token>'
```

### Build the allow-list

Find your template ids:

```bash
curl -s "$AWX_API_URL/api/v2/job_templates/" -H "Authorization: Bearer $AWX_TOKEN" | python3 -c "import sys,json;[print(t['id'], t['name']) for t in json.load(sys.stdin)['results']]"
```

```bash
export AWX_ALLOWED_JOB_TEMPLATES=42,43 AWX_TEMPLATE_ENABLE_FIREWALL=42 AWX_TEMPLATE_RESTORE_CONFIG=43
```

**The allow-list defaults to empty, and empty means nothing launches.** Every job is additionally scoped with `limit` to one host, so a template targeting a whole inventory cannot become a fleet-wide change.

---

## 4. Run the end-to-end scenario

Against the contract mocks:

```bash
node tools/mock-externals/server.js
```

```bash
./scripts/e2e-scenario.sh
```

Against real systems — same script, different environment:

```bash
WAZUH_API_URL=https://wazuh-manager:55000 GVM_API_URL=https://gvm:9390 AWX_API_URL=https://awx ./scripts/e2e-scenario.sh
```

The script prints which URLs it used, so a run's verification status is never ambiguous.

---

## 5. What to check before trusting a run

- `GET /health` → `rlsForced: true`
- `GET /api/v1/integrations/health` → all three `healthy`
- `GET /api/v1/admin/audit/verify` → `valid: true`
- A finding only reaches `resolved` with a `validatedAt` — enforced by a database CHECK constraint, not by convention.
