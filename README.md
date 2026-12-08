# SecurityIQ

**Endpoint + AI Agent Security Intelligence** — the correlation, scoring and
governance layer above Wazuh, OpenVAS/GVM and Ansible AWX.

---

## What this is, and what it is not

The PTG strategy selects an open-source stack — **Wazuh** (EDR/SIEM), **OpenVAS/
Greenbone** (vulnerability scanning) and **Ansible AWX** (patch/config) — and
names the missing piece explicitly in §2.1:

> *"A unified custom dashboard aggregating all three via API is a viable Phase-2
> enhancement, not a Phase-1 requirement."*

**SecurityIQ is that Phase-2 layer.** It replaces none of the three tools. It
reads from them, resolves their output onto one endpoint identity, scores risk
in a way that is explainable and control-aware, governs AI agents running on the
estate, and gates every response action behind eight decision checks.

It is **not** a replacement EDR, it does **not** ship a kernel driver, and it
does **not** mutate endpoint configuration directly — remediation is delegated
to AWX, which already owns the credentials, the execution and the rollback.

---

## Quick start

Four commands from a clean checkout. Requires **Docker**, **Node 20+**, and
**Go 1.21+** (only if you want to build the agent).

```bash
npm install
```

```bash
docker compose up -d postgres
```

```bash
cp .env.example .env && npm run migrate && npm run seed
```

```bash
npm run dev
```

Then open **http://localhost:3100** and sign in as any seeded role.

| Service | URL |
|---|---|
| Web console | http://localhost:3100 |
| API | http://localhost:8000 |
| OpenAPI docs | http://localhost:8000/docs |
| Health (incl. RLS status) | http://localhost:8000/health |

### Sign-in roles

Development sign-in has no password — pick a role and watch the console change.
`RBAC` is capability-driven, so the navigation, the panels and the permitted
actions all shift with the role.

| Email | Role | What you will see |
|---|---|---|
| `ciso@securityiq.dev` | CISO / Risk | Everything, including audit and approvals |
| `endpoint@securityiq.dev` | Endpoint Security | Endpoints, compliance, response execution — no agents, no audit |
| `analyst@securityiq.dev` | SOC Analyst | Cases and investigation, recommend-only on response |
| `agentowner@securityiq.dev` | AI-Agent Owner | Agent inventory, guardrails, exception requests |
| `detection@securityiq.dev` | Detection Engineering | Rule lifecycle and tuning |
| `audit@securityiq.dev` | Compliance / Audit | Read-only plus the hash-chained audit trail |
| `itops@securityiq.dev` | IT Operations | Endpoints, patch state, remediation execution |
| `admin@securityiq.dev` | Platform Admin | Users, roles, integrations |

---

## Running the endpoint agent

The Go agent is **read-only** and does three things: discover posture, validate
rules against it, and report. It never mutates the device.

> **Positioning.** For the PTG estate, **Wazuh is the agent** — one agent per
> endpoint, per the strategy. This agent exists for two reasons: it demonstrates
> the fact/rule contract end-to-end without a Wazuh deployment, and it covers
> hosts where a Wazuh agent is not or cannot be installed. Its collectors
> deliberately mirror osquery's table shape so the *same rule engine* evaluates
> agent-collected and Wazuh-collected facts identically.

```bash
npm run agent:build
```

```bash
./bin/securityiq-agent collect --state ./agent-state
```

```bash
./bin/securityiq-agent validate --state ./agent-state --rules agent/securityiq-agent/rules/baseline.json
```

```bash
./bin/securityiq-agent run --once --state ./agent-state --rules agent/securityiq-agent/rules/baseline.json --server http://localhost:8000
```

Drop `--once` to run the two continuous loops (fast heartbeat, slow full sweep,
both jittered). Cross-compiles to `darwin/amd64`, `darwin/arm64`, `linux/amd64`,
`linux/arm64` and `windows/amd64` from one build.

---

## Connecting the real stack

Every connector reports `not_configured` until you set its variables, and tells
you exactly which ones are missing. Nothing fails; the panel just says so.

```bash
# .env — Wazuh manager API
WAZUH_API_URL=https://wazuh.internal:55000
WAZUH_API_USER=securityiq-readonly
WAZUH_API_PASSWORD=...
```

| Connector | Reads | Ports (strategy §3.2) |
|---|---|---|
| **Wazuh** | Agent inventory, syscollector hardware/OS/packages/ports, agent status | SecurityIQ → API `55000`; endpoint → manager `1514`/`1515` |
| **GVM** | Authenticated scan reports, CVE findings with CVSS and **scan age** | SecurityIQ → GVM `9390`/`443`; GVM → endpoint `22` / `5985-5986` |
| **AWX** | Host patch state, job history, reachability | SecurityIQ → AWX `443`; AWX → endpoint `22` / `5985-5986` |

Check them at **Overview → Integration health**, or:

```bash
curl -s http://localhost:8000/api/v1/integrations/health -H "Authorization: Bearer $TOKEN"
```

---

## The AI reasoning service (optional)

```bash
cd services/security-ai && python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt && uvicorn app.main:app --port 8100
```

It ranks competing hypotheses over evidence and states its uncertainty. It has
**no write path to response execution** — it proposes; the decision gates and a
human decide. With `AI_MODE=llm` and Azure OpenAI configured, model output still
passes a grounding gate and degrades *visibly* to the deterministic answer when
it fails.

---

## What is worth looking at

A few things in here are load-bearing and easy to miss.

**Row-level security actually enforces.** PostgreSQL exempts a table's owner
from RLS unless `FORCE ROW LEVEL SECURITY` is set — so an app connecting as the
table owner has policies that pass review and enforce nothing. Migration 001
creates a separate non-owner `securityiq_app` role and forces RLS. `GET /health`
reports `rlsForced` so a green check cannot hide a broken configuration.

**One connection per request.** The tenant GUC is session state, and a session
is a pooled connection. Setting it outside a transaction lets a later query in
the same request land on a connection carrying a *previous* request's tenant.
`TenancyInterceptor` pins one transaction per request and sets the tenant
`is_local`, so it dies on commit.

**Four rule states, not two.** `pass` / `fail` / `error` / `not_applicable`. An
agent that could not *read* BitLocker state has not proven non-compliance.
Compliance rate excludes `error` and `not_applicable` entirely — counting an
unreadable control either way would be a lie.

**Shadow rules are measured, never actioned.** A rule reaches `active` only
after shadow has measured its real false-positive rate on the fleet, and the
author cannot approve their own rule (enforced in code *and* by a CHECK
constraint).

**Controls must be verified and fresh.** A control nobody has checked earns no
risk reduction. The seed deliberately includes a 30-day-stale control so you can
watch it get refused credit in the waterfall.

**Identity confidence gates automation.** Nothing below `HIGH` may be acted on
automatically. Try executing a response against the seeded endpoint — it blocks
at the first gate, because a device you cannot confidently identify is a device
you might contain by mistake.

**The audit log is append-only and hash-chained.** `UPDATE` and `DELETE` are
revoked at the database level. **Audit → Chain verified** re-verifies it.

---

## Layout

```
apps/security-web/          Next.js 14 console (capability-driven navigation)
services/security-api/      NestJS modular monolith
  src/modules/scoring/        five scoring engines + golden tests
  src/modules/response/       eight decision gates
  src/modules/connectors/     Wazuh · GVM · AWX adapters
  src/modules/coverage/       incumbent → open-source capability map
  src/migrations/             schema, roles, forced RLS, grants
services/security-ai/       FastAPI reasoning service (advisory only)
agent/securityiq-agent/     Go posture agent (read-only, stdlib only)
ontology/                   TTL spine + SHACL constraints
docs/                       architecture and design notes
```

---

## Tests

```bash
npm test
```

```bash
cd agent/securityiq-agent && go test ./...
```

```bash
cd services/security-ai && .venv/bin/python -m pytest tests/ -q
```

The five scoring engines are pinned by **golden tests** taken from the worked
examples in the source compendium — `93.8 TRUSTED`, `71 CONTAIN WITH APPROVAL`,
`65 SUSPEND`, `58 INVESTIGATE`, `59.8 ELEVATED P2`. They are the only
unambiguous acceptance criteria the source documents provide, so they were
written before the engines and should stay that way.

---

## Known issues

- **Next.js advisories.** Pinned to `14.2.35` (latest patched 14.x). Two
  advisories remain that are only resolved by moving to Next 16 — a breaking
  change worth doing deliberately, not as a side effect. For a security product
  this should be closed before any shared deployment.
- **Development auth.** `AUTH_MODE=dev` mints local tokens and refuses to run
  when `NODE_ENV=production`. Entra ID via MSAL replaces it.
- **Single-tenant shortcut.** Agent enrolment resolves the `default` tenant. In
  production the tenant comes from the device's client certificate, issued at
  enrolment. This is the one place that must change before multi-tenant use.
- **Device keys are software-held.** The agent generates an Ed25519 key on disk.
  Production seals it in a TPM 2.0 or the Secure Enclave — which is why
  `verification_strength` scores a software key at 55 and a TPM at 95.
