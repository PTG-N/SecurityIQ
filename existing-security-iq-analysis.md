# SecurityIQ — Existing Implementation Analysis (Phase 0)

**Date:** 2026-08-24
**Scope:** read-only inspection. No file was modified while producing this document.
**Repository:** `/Users/chandray/Documents/AAATech_Projects/Security_IQ_Process/SecurityIQ`

> **Headline finding.** SecurityIQ is *not* a greenfield project. It is a mature,
> opinionated, multi-tenant security-intelligence platform with an existing Wazuh
> integration, an existing canonical event model, an existing detection engine,
> an existing threat-hunting surface, an existing correlation engine, an existing
> eight-gate response pipeline, hash-chained audit and forced row-level security.
>
> The correct action is therefore **extension, not construction**. The bulk of the
> requested "endpoint security" capability already exists under different names.
> This document records what is there so that the gap analysis measures the real
> delta rather than an imagined one.

---

## 1. Current architecture

```
apps/security-web/          Next.js 14.2.35 (App Router) · Tailwind · TanStack Query · Recharts
services/security-api/      NestJS 10 modular monolith · TypeORM 0.3 · PostgreSQL 16
services/security-ai/       FastAPI reasoning service (OPTIONAL, advisory only, no write path)
agent/securityiq-agent/     Go posture agent (read-only, stdlib only)
ontology/                   TTL spine + SHACL constraints
docker-compose.yml          postgres:16-alpine + neo4j:5-community
```

| Layer | Technology | Notes |
|---|---|---|
| Frontend | **Next.js 14.2.35**, React 18.3, Tailwind 3.4, TanStack Query 5, Recharts 2 | Capability-driven navigation in `Shell.tsx` |
| Backend | **NestJS 10** modular monolith | 21 feature modules under `src/modules/` |
| ORM | **TypeORM 0.3.20** | `synchronize: false` — schema owned by migrations |
| Database | **PostgreSQL 16** | Forced RLS, non-owner app role `securityiq_app` |
| Graph | **Neo4j 5 Community** | Optional projection layer (`GRAPH_PROJECTION_ENABLED`) |
| AI | **FastAPI** (Python) | Optional; degrades visibly to deterministic answers |
| Endpoint agent | **Go 1.21** stdlib only | Read-only posture collection |
| API gateway | *None separate* — NestJS is the single ingress at `:8000` | All routes under `/api/v1/*` |

**There is no separate API gateway service.** The NestJS monolith *is* the gateway.
Any new endpoint-security API must be a NestJS module mounted under `/api/v1/`, not
a new microservice.

---

## 2. Existing modules (`services/security-api/src/modules/`)

| Module | Responsibility |
|---|---|
| `admin` | Users, roles, platform configuration |
| `agents` | AI-agent inventory (D3) — *not* endpoint agents |
| `ai-security` | AI-agent guardrails, actions, reasoning receipts |
| `alerts` | Unified multi-source alert surface |
| `connectors` | **Wazuh · GVM · AWX · Zscaler adapters**, registry, health, normalizer |
| `correlation` | Cross-vendor device timeline, multi-source corroboration |
| `coverage` | Incumbent→open-source capability map (already scores Falcon Prevent/Insight) |
| `data-security` | Data assets, classification, access policy |
| `detection` | **Deterministic EDR detection engine** + MITRE matrix + process tree |
| `graph-projection` | Neo4j projection and graph insights |
| `hunting` | **Threat hunting** across events/alerts/vulns/assets |
| `identity` | Endpoint identity confidence scoring |
| `ingest` | Agent telemetry ingest |
| `policy-engine` | Policy decisions |
| `reporting` | Risk posture, scorecard, exec dashboard |
| `response` | **Eight decision gates**, closed action catalogue, AWX dispatcher |
| `risk` | Risk assessment orchestration |
| `rules` | Detection-rule lifecycle (shadow → active, SoD-enforced) |
| `scenarios` | Guided live demonstrations |
| `scoring` | Five scoring engines, golden-test pinned |
| `vulnerability` | CVE/CVSS/EPSS/KEV vulnerability risk |

---

## 3. Existing database entities (39)

Endpoint-security-relevant entities that **already exist** and must be reused:

| Entity | Table | Relevance |
|---|---|---|
| `SecurityEvent` | `security_event` | **The canonical event model.** Already carries device, host, user, src/dst IP+port, process name/path, **command line**, file path, **file hash**, rule id/description, **MITRE technique + tactic**, `rawEvent`, action, policy ref. Append-only (UPDATE/DELETE revoked). |
| `Detection` | `detection` | Internal engine verdict: rule, severity, technique, MITRE, confidence, explanation, evidence, **`processChain`**, actionable, status |
| `Alert` | `alert` | Analyst-facing multi-source alert, links to detection + events + evidence |
| `Endpoint` | `endpoint` | Device identity, confidence band, criticality, data classification, zone |
| `ProcessEvent` | `process_event` | pid, ppid, name, path, cmdline, parent name/path, `parentKnown`, user, uid, first/last observed |
| `SessionEvent` | `session_event` | Logged-in users, session type, remote host |
| `ConnectionEvent` | `connection_event` | Network connections |
| `Evidence` | `evidence` | Bitemporal evidence with authority + confidence |
| `MitreTechnique` | `mitre_technique` | **ATT&CK reference data — non-tenant, SELECT-only.** Mappings seeded, never invented |
| `ResponseAction` | `response_action` | Action lifecycle + outcome |
| `DecisionGateEvaluation` | `decision_gate_evaluation` | Per-gate verdicts |
| `Vulnerability` | `vulnerability` | CVE findings with CVSS/EPSS/KEV |
| `AuditLog` | `audit_log` | **Hash-chained, append-only, UPDATE/DELETE revoked at DB level** |
| `Integration` | `integration` | Connector registry + health |
| `DeviceAgent` | `device_agent` | Agent enrolment, heartbeat, silence detection |

**Conclusion for Phase 4:** the canonical endpoint event model *already exists*.
`SecurityEvent` covers every field the brief listed except `registry` and
`responseStatus`. A competing `EndpointSecurityEvent` model must **not** be created.

---

## 4. Existing APIs (selected, endpoint-security relevant)

| Route | Capability | Provides |
|---|---|---|
| `GET /api/v1/detections` | `behavior:read` | Detections, newest first |
| `GET /api/v1/detections/rules` | `behavior:read` | Detection rule catalogue |
| `GET /api/v1/detections/attack-matrix` | `behavior:read` | **MITRE ATT&CK coverage** |
| `GET /api/v1/detections/process-tree/:deviceId` | `behavior:read` | **Observed process tree** |
| `POST /api/v1/detections/:key/status` | `detection:tune` | Triage |
| `GET /api/v1/hunt` | `behavior:read` | **Threat hunt** across 4 domains |
| `GET /api/v1/hunt/facets` | `behavior:read` | Real filter values |
| `GET /api/v1/hunt/asset/:deviceId` | `behavior:read` | Asset pivot |
| `GET /api/v1/correlation/device/:deviceId` | `behavior:read` | **Unified timeline** |
| `GET /api/v1/correlation/multi-source` | `behavior:read` | Corroborated devices |
| `GET /api/v1/response/catalogue` | `case:read` | Closed action set |
| `POST /api/v1/response/actions` | `response:recommend` | Propose |
| `GET /api/v1/response/actions/:key/preflight` | `case:read` | **Eight-gate evaluation** |
| `POST /api/v1/response/actions/:key/approve` | `response:approve` | Approve (never own) |
| `POST /api/v1/response/actions/:key/execute` | `response:execute` | Execute |
| `GET /api/v1/integrations/health` | `integration:read` | Connector health |
| `GET /api/v1/integrations/coverage` | `report:read` | Capability coverage map |
| `POST /api/v1/integrations/:key/sync` | `integration:write` | Collect + land evidence |
| `GET /api/v1/endpoints`, `/:deviceId` | `endpoint:read` | Endpoint inventory + detail |
| `GET /api/v1/alerts` | (alerts module) | Unified alerts |

---

## 5. Existing integrations

| Connector | File | Status |
|---|---|---|
| **Wazuh** | `connectors/adapters/wazuh.connector.ts` | **Present and substantial** |
| **GVM / OpenVAS** | `connectors/adapters/gvm.connector.ts` | Present — scans, CVE findings, scan age |
| **AWX** | `connectors/adapters/awx.connector.ts` | Present — host patch state, job launch with allow-list |
| **Zscaler ZIA** | `connectors/zscaler/` | Present — users, locations, apps |
| Velociraptor | — | **Absent** |
| osquery / Fleet | — | **Absent** (agent mirrors osquery table shape, but no Fleet integration) |
| ClamAV | — | **Absent** |

### 5.1 Existing Wazuh functionality (detail)

`WazuhConnector extends BaseConnector` and already implements:

- `probe()` — `/agents/summary/status`
- `authenticate()` — Basic → short-lived JWT via `/security/user/authenticate`
- `collect(since)` — agent enumeration + per-agent syscollector **hardware, os, packages, ports, processes**, `/syscheck` FIM, `/vulnerability`, SCA
- `collectAlerts(since, limit)` — Wazuh **indexer** `wazuh-alerts-*/_search` (degrades to `[]` without `WAZUH_INDEXER_URL`)
- `collectFim(agentId)` — `/syscheck/{id}`
- `collectSca(agentId)` — policies + checks, preserving `not applicable`
- `collectVulnerabilities(agentId)` — `/vulnerability/{id}`

Emits `CanonicalObservation` with fact tables: `system_info`, `installed_software`,
`listening_ports`, `agent_status`, `processes`, `file_integrity`, `sca_checks`,
`wazuh_vulnerabilities`.

**Declared as read-only:** `permissions: 'Read-only: agents:read, syscollector:read, alerts:read. No agent management.'`

**Wazuh gaps:** no `rootcheck` (rootkit detection), no dedicated agent-inventory/
agent-status query surface, no Wazuh rule/MITRE metadata reads, **no Active Response**.

---

## 6. Existing endpoint-security functionality

| Capability | Where it lives | Maturity |
|---|---|---|
| Endpoint inventory + identity | `identity`, `endpoint` entity | Strong — confidence scored and explained |
| Process telemetry | `process_event`, `detection.processTree()` | Present — **sampled, not streamed** (documented honestly) |
| Session telemetry | `session_event` | Present |
| Network telemetry | `connection_event`, `security_event` src/dst | Present |
| FIM | Wazuh `/syscheck` → `file_integrity` facts | Present via connector |
| Detection engine | `detection/detection.engine.ts` + `techniques.ts` | Strong — deterministic, pure functions, no model on detection path |
| MITRE ATT&CK | `mitre_technique` table + `attackMatrix()` + per-detection mapping | Present — reference data, never invented |
| Threat hunting | `hunting/` | Present — structured filters, `notApplicable` honesty |
| Correlation / timeline | `correlation/` | Present — vendor-agnostic, asserted not inferred |
| Response gating | `response/decision-gates.ts` (8 gates) | Strong |
| Response dispatch | `response/dispatcher.service.ts` | **Partial — see §7** |
| Audit | `common/audit/` hash-chained | Strong |
| RBAC | `common/auth/capabilities.ts` | Strong — capability-driven, 40 capabilities, 11 roles |
| Multi-tenancy | Forced RLS + `TenancyInterceptor` one-txn-per-request | Strong |

---

## 7. Existing limitations (found, not assumed)

1. **`edr_delegate` response actions are never dispatched.** `DispatcherService.dispatch()`
   routes `mdm_delegate` → AWX and `internal` → SecurityIQ, but returns
   *"requires a 'edr_delegate' connector, which is not configured"* for
   `ISOLATE_ENDPOINT`, `TERMINATE_PROCESS`, `QUARANTINE_FILE`, `BLOCK_HASH`,
   `BLOCK_PROCESS`. **This is the single largest active-response gap.**
   (Honest behaviour — it does not report false success — but the capability is absent.)
2. **No live endpoint query.** Everything is pull-on-a-schedule (hourly cron) or
   agent-push. An analyst cannot ask a specific endpoint a question *right now*.
3. **No forensic/DFIR collection.** No memory, no MFT, no registry hives, no timeline artefacts.
4. **No malware scanning layer.** No ClamAV, no YARA, no verdict model.
5. **No native-OS prevention posture.** Defender/ASR/Exploit-Guard/Gatekeeper/SELinux
   state is not read or surfaced.
6. **No rootkit detection ingest.** Wazuh `rootcheck` is not collected.
7. **No registry telemetry field** on `SecurityEvent`.
8. **No Endpoint Security section in the UI.** Detections, hunting, correlation and
   the ATT&CK matrix all have working APIs with **no page rendering them**.
9. **Process telemetry is sampled.** A process that starts and exits between sweeps
   is invisible. Documented in `process-event.entity.ts`.
10. **Alerts from Wazuh require the indexer.** Without `WAZUH_INDEXER_URL`, alerts are skipped.

---

## 8. Files that must NOT be changed

These encode security invariants, are pinned by golden tests, or are schema-of-record.

| File | Why |
|---|---|
| `src/migrations/1735689600000-InitialSchema.ts` … `1735820000000-ZscalerFoundation.ts` | **Applied migrations. Never edit — only add new ones.** |
| `src/common/audit/hash-chain.ts` | Audit chain integrity; spec-pinned |
| `src/common/tenancy/tenancy.interceptor.ts` | One-transaction-per-request tenant binding |
| `src/common/auth/separation-of-duties.ts` | SoD enforcement, spec-pinned |
| `src/modules/scoring/*.ts` (five engines) | **Golden tests pinned to source compendium** — 93.8 / 71 / 65 / 58 / 59.8 |
| `src/modules/response/decision-gates.ts` | The eight gates; spec-pinned |
| `src/modules/detection/detection.engine.ts`, `techniques.ts` | Detection determinism; spec-pinned |
| `src/entities/base.entity.ts` | Bitemporal contract |
| `src/entities/mitre-technique.entity.ts` | Non-tenant SELECT-only reference data |
| `src/data-source.ts`, `src/app.module.ts` (`synchronize:false`) | Schema ownership |

## 9. Files that can safely be EXTENDED (additively)

| File | Safe extension |
|---|---|
| `src/modules/connectors/adapters/wazuh.connector.ts` | **Add** methods (rootcheck, agents, MITRE, active response). Do not alter `collect()` semantics. |
| `src/modules/connectors/connectors.service.ts` | Register additional connectors in the map + `endpointFor()` |
| `src/modules/response/dispatcher.service.ts` | Add an `edr_delegate` branch. Keep the honest-failure default. |
| `src/common/auth/capabilities.ts` | Append capabilities + grant to roles (additive only) |
| `src/entities/index.ts` | Export new entities |
| `src/entities/security-event.entity.ts` | Widen `EventSource` union (with a matching migration for the CHECK constraint) |
| `src/app.module.ts` | Import a new module |
| `apps/security-web/src/components/Shell.tsx` | Append a NAV entry |
| `.env.example` | Append configuration blocks |
| `docker-compose.yml` / new compose file | Add **profile-gated** services only |

## 10. New files are the preferred vehicle

New adapters, a new `endpoint-security` module, new entities, a new migration, new
pages and new specs carry **zero regression risk** and are the default choice.

---

## 11. Baseline test result (before any change)

```
Test Suites: 17 passed, 17 total
Tests:       266 passed, 266 total
Time:        4.845 s
```

This is the regression bar. Phase 21 verification compares against it.
