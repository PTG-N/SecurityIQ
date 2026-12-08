# SecurityIQ — Demo Guide

Everything needed to run and present SecurityIQ on a Mac.

---

## Part 1 · What SecurityIQ is

SecurityIQ is the **intelligence, risk and governance layer** over an endpoint
estate. It does not replace your EDR, scanner or patch tool — it reads from
them, correlates their output onto one identity per device, scores risk in a
way you can explain to an auditor, and gates every response action.

```
  ENDPOINTS
  ┌──────────────────────────────────────────────────────────┐
  │  SecurityIQ agent (read-only)     Wazuh agent            │
  │  posture · rules · processes      telemetry · FIM · SCA  │
  └───────────────┬──────────────────────────┬───────────────┘
                  │ signed, gzipped          │
                  ▼                          ▼
  ┌──────────────────────────────────────────────────────────┐
  │  COLLECT      agent ingest  ·  Wazuh / GVM / AWX APIs     │
  │  NORMALIZE    one canonical fact model, whatever source   │
  │  RESOLVE      serial → hostname → key; one device, one ID │
  │  SCORE        D1 confidence · D2 behaviour · D3 agent     │
  │               D4 relationship · D5 composite risk          │
  │  DECIDE       policy engine · 8 decision gates             │
  │  ACT          allow-listed, host-scoped, via AWX           │
  │  VALIDATE     rescan proves it worked — or it didn't       │
  └──────────────────────────────────────────────────────────┘
```

### The five dimensions

| | Question it answers | Where the data comes from |
|---|---|---|
| **D1** Endpoint Identity | *Is this device what it claims to be?* | Agent posture, Wazuh syscollector, AWX inventory |
| **D2** Human & Process Behaviour | *What are people and processes doing?* | Process tree, sessions, Wazuh alerts |
| **D3** AI Agent Identity | *What are AI agents doing, and were they allowed to?* | Agent registry, tool invocations |
| **D4** Communications | *What is this talking to, and should it?* | Network connections, destination trust |
| **D5** Risk & Change | *What actually matters right now?* | All of the above + vulnerabilities + business context |

### Four ideas worth understanding before you present

**1 · Identity confidence gates everything.** A device scores 0–100 on how
certain we are it is what it claims. Below 75, **no automated action is
permitted against it** — because containing the wrong laptop is worse than
containing nothing. A single evidence source caps the score around 73: one
source cannot corroborate itself. Adding Wazuh lifts it to ~80.

**2 · Four rule states, not two.** `pass` / `fail` / `error` /
`not_applicable`. An agent that could not *read* BitLocker has not proven
non-compliance. Compliance rate excludes `error` and `not_applicable` — counting
an unreadable control either way would be a lie.

**3 · Controls must be verified and fresh.** A control nobody has checked in 30
days earns no risk reduction. The seed deliberately includes a stale one so you
can watch it get refused credit.

**4 · A remediation is not done until a rescan proves it.** "We ran the patch
job" and "the finding is gone" are different claims. Only the second closes a
vulnerability — enforced by a database constraint, not by convention.

---

## Part 2 · Prerequisites

Already present on this Mac. Verified.

| Requirement | Status | Notes |
|---|---|---|
| **Docker Desktop** | ✅ 29.6.2 | Must be **running** before you start |
| **Node.js 20+** | ✅ v25.2.1 | |
| **Python 3.9+** | ✅ 3.9.6 | Only for the optional AI service |
| **Go** | not installed | **Not needed** — agent binaries are prebuilt |
| RAM | — | ~4 GB free for Postgres + Neo4j |
| Ports | — | 3100, 8000, 5442, 7474, 7687, 8010–8013, 8100 |

### What you must do

1. **Start Docker Desktop** and wait for the whale icon to settle.
2. Run one command (below).

That is the entire list.

---

## Part 3 · Running it

```bash
cd /Users/chandray/Documents/AAATech_Projects/Security_IQ_Process
```

```bash
./scripts/demo-start.sh
```

Takes ~2 minutes on first run. It is idempotent — safe to re-run any time.
It starts Postgres and Neo4j, applies migrations, loads seed data, starts the
external-system mocks, starts the API and console, enrols the endpoint agent on
your Mac, and syncs evidence from all three connectors.

| | |
|---|---|
| **Web console** | http://localhost:3100 |
| API docs (OpenAPI) | http://localhost:8000/docs |
| Health | http://localhost:8000/health |
| Neo4j browser | http://localhost:7474 — `neo4j` / `securityiq123` |

```bash
./scripts/demo-stop.sh     # stop, keep data
```

```bash
./scripts/demo-reset.sh    # wipe and start clean
```

---

## Part 4 · The demo, in order

Roughly 12 minutes. Sign in at http://localhost:3100 — **no password**, pick a role.

### 1 · RBAC is real (1 min)

Sign in as **`endpoint@securityiq.dev`**. Note the sidebar: no *AI Agents*, no
*Audit*. Sign out, sign in as **`ciso@securityiq.dev`** — both appear.

> Navigation is driven by capabilities, not roles. The API refuses the same
> calls the UI hides, so this is not cosmetic.

### 2 · Endpoint identity (2 min)

**Endpoints** → click your Mac.

Show the confidence breakdown — five weighted components, the base score, then
the adjustments. Point at **"Device is not enrolled in MDM: −2.0"**.

Then **Automation eligibility: may auto-contain = false.**

> This device scores ~73, below the 75 threshold. SecurityIQ will not act
> automatically against a device it cannot confidently identify. That is not a
> setting — it is a gate the response engine enforces.

Scroll to **Control validation**: real findings from your actual Mac —
FileVault off, no EDR, not MDM-enrolled. Note two rules are `not applicable`
(Windows-only) rather than failed.

### 3 · Multi-source correlation (2 min) — *the strongest moment*

**Endpoints** → **FIN-WKS-027** (from Wazuh). Confidence **80.50 HIGH**,
**3 corroborating sources**.

> Same scoring model, different answer. Wazuh, AWX and GVM all reported on this
> host and corroborate each other. A single source caps consistency at 60 — one
> source cannot confirm itself. This is why adding Wazuh is worth doing: it
> moves devices across the automation threshold with evidence, not by tuning.

### 4 · AI agent governance (2 min)

**AI Agents** → **Financial Reconciliation Agent**.

Show **Granted vs used**: `external_upload` in red under *undeclared use — tool
drift*; `erp_match`, `generate_report` in amber under *granted but never used —
over-permissioned*.

> Both directions matter. An agent doing something it never declared is drift.
> An agent holding permissions it never uses is over-privileged.

Show the risk breakdown and the recent trace with the **blocked** upload.

### 5 · Compliance and coverage (1 min)

**Compliance** → fleet rule table, then the **incumbent → open-source coverage
map**: 16 modules from CrowdStrike, Zscaler and ManageEngine.

> Five fully covered, eight partial, one staffing-only, and **one genuine gap** —
> browser isolation has no credible open-source substitute. We count `partial`
> separately from `covered`, because reporting a trade-off as a capability is
> how a gap becomes a surprise during an incident.

### 6 · The end-to-end loop (3 min) — *the closer*

In a terminal:

```bash
./scripts/e2e-scenario.sh
```

Narrate as it runs:

- **Step 1** — evidence lands from Wazuh, AWX, GVM
- **Step 3** — GVM scan finds CVE-2026-1842, CVSS 8.8
- **Step 4** — D5 risk *before*, driven by that CVE
- **Step 5** — action proposed by an analyst, **approved by a different
  person**, executed by a third. AWX job dispatched, scoped to one host
- **Step 6** — **rescan validates**: the CVE is gone
- **Step 7** — risk drops
- **Step 8** — hash-chained audit trail, `chain valid=True`

> Notice the action was *proposed*, *approved* and *executed* by three different
> identities, and the AWX job was scoped with `limit` to a single host. There is
> no "run command" action anywhere in this system — the catalogue is closed.

### 7 · Audit (1 min)

**Audit** → *Chain verified*, every action recorded.

> Append-only and hash-chained. `UPDATE` and `DELETE` are revoked at the
> database level, so altering history breaks verification from that point on.

---

## Part 5 · Questions you will be asked

**"Is this real data or a demo?"**
The endpoint data is genuinely from this Mac — FileVault state, running
processes, network connections. The Wazuh/GVM/AWX data comes from **contract
mocks** that implement those APIs, because standing up all three needs ~12 GB.
Point the `*_API_URL` variables at real systems and the same demo runs
unchanged.

**"Could an attacker just stop the agent?"**
Yes, if they have local admin — and we assume they do. There is no OS-enforced
anti-tamper without Windows PPL or an Apple entitlement. The defence is
detection: a missed heartbeat marks the device silent, and that is a finding.

**"Why does my Mac score badly?"**
Because it genuinely is: FileVault off, no EDR, no MDM. The score is honest.

**"What is not built?"**
D2 behavioural analytics beyond detection rules; D4 lateral-movement path
analysis; no network/EDR enforcement connector, so 9 of 18 response actions
record but do not enforce — and they report that plainly rather than claiming
success.

---

## Part 6 · Troubleshooting

| Symptom | Fix |
|---|---|
| `demo-start.sh` fails at prerequisites | Start Docker Desktop, wait for it to settle |
| API won't start | `tail -30 /tmp/siq-app.log`; check port 8000 is free |
| Console shows zeroes | Sign in as `ciso@` — other roles legitimately can't see some panels |
| Graph views empty | Neo4j slow to start: `docker compose ps` |
| Agent won't run (`killed`) | `codesign --force --sign - bin/securityiq-agent` |
| Want a clean slate | `./scripts/demo-reset.sh` |

Logs: `/tmp/siq-app.log` · `/tmp/siq-mocks.log` · `/tmp/siq-ai.log`
