# Central Endpoint & Device Management — Gap Analysis

**Date:** 2026-08-24
**Scope:** read-only inspection. No file was modified while producing this document.
**Target scale:** ~2,000 employees · ~5,000 devices · ~1,500 managed endpoints

> **Headline finding.** The Employee / Device / Endpoint / Agent distinction the
> brief asks for is **already half-modelled**, and the half that exists is the
> half that is expensive to get right. `IdentityPrincipal` is documented in the
> code as the employee population and is deliberately kept separate from
> `AppUser` (the handful of people who sign in). `Endpoint` already carries
> device class, business unit, tags and a `discovered` identity state for
> unattributed devices.
>
> **No new Employee, Device or Asset entity is needed, and creating one would
> violate the brief.** What is genuinely missing is the *link* between employee
> and device, and the *management projection* of the Wazuh agent onto the
> endpoint record.

---

## 1. Inspection findings

### Architecture (unchanged from the platform analysis)

| Layer | Technology |
|---|---|
| Frontend | Next.js 14.2.35 · Tailwind · TanStack Query · Recharts |
| Backend | NestJS 10 modular monolith · TypeORM 0.3 · PostgreSQL 16 |
| Graph | Neo4j 5 Community (optional projection) |
| Auth | Dev JWT / Entra ID · **capability-driven RBAC**, not role-driven |
| Audit | Hash-chained, append-only `audit_log`; `UPDATE`/`DELETE` revoked at DB level |
| Tenancy | Forced RLS + one-transaction-per-request `TenancyInterceptor` |
| Ingress | The NestJS monolith **is** the gateway. There is no separate API gateway. |

### The four concepts, and where each already lives

| Concept | Existing home | Evidence |
|---|---|---|
| **Employee** | `identity_principal` | Entity comment: *"the population an external platform enforces policy on, which may be every employee."* Has `department`, `groups`, `email`, `status`, `principalType`. Explicitly **not** folded into `app_user`. |
| **SecurityIQ operator** | `app_user` | ~11 seeded roles. Feeds RBAC. **Not** the employee population. |
| **Device / Asset** | `endpoint` | Has `deviceClass`, `businessUnit`, `networkZone`, `managementSystem`, `tags`, `serial`, and `identityState` including `discovered` for unattributed devices. |
| **Managed endpoint** | `endpoint` **with an agent** | A derived condition, not a separate entity. |
| **SecurityIQ agent** | `device_agent` | Go posture agent: `publicKey`, `agentVersion`, `lastHeartbeatAt`, `status: active\|silent\|revoked`. |
| **Wazuh agent** | *(connector only)* | `WazuhConnector.getAgents()` / `getAgentStatus()` fetch them; **nothing projects them onto `endpoint`.** |
| **Location / site** | `location` | Vendor-neutral, hierarchical via `parentLocationId`. |

### Existing infrastructure available for reuse

| Need | Existing component | Status |
|---|---|---|
| Wazuh integration | `WazuhConnector` — agents, status, syscollector, FIM, SCA, rootcheck, vulnerabilities, MITRE, Active Response | **Present and extensive** |
| Connector health | `BaseConnector.health()` — *"Must never throw"*; returns `not_configured` / `unreachable` | **Present** — §13 failure handling is already satisfied structurally |
| Scheduled sync | `ConnectorsService.scheduledSync()` — hourly, per-connector, one failure never stops the others | **Present** |
| Identity resolution | `NormalizerService` resolves observations onto one endpoint identity | **Present** |
| Endpoint list/detail API | `IdentityController` at `/api/v1/endpoints` | **Present** |
| Reporting | `ReportingService` — SQL rollups + `KPI_TARGETS` scorecard | **Present** |
| RBAC | `capabilities.ts` — `endpoint:read`, `endpoint:write`, `integration:read/write` already exist | **Present** |
| Audit | `AuditService.append()` — hash-chained | **Present** |
| Deployment platform | **`AwxConnector.launchJob()`** — allow-listed templates, `limit`-scoped to one host | **Present — this is the deployment platform §8 asks for** |
| UI shell/design system | `Shell`, `Card`, `Stat`, `Band`, `PageHeader` | **Present** |

---

## 2. Gap matrix

| # | Existing capability | Missing capability | Reuse | Minimal change |
|---|---|---|---|---|
| 1 | `identity_principal` holds employees with department and groups | Nothing links an employee to the devices they use | **REUSE the entity as-is** | Add `owner_principal_id` FK on `endpoint` |
| 2 | `endpoint.primaryOwner` is free text | Not resolvable to a person; cannot answer "which devices does this employee have" | Keep the column for back-compat | FK above becomes the resolvable link; text stays as the fallback label |
| 3 | `location` exists, hierarchical | No endpoint is attached to a location | **REUSE** | Add `location_id` FK on `endpoint` |
| 4 | `endpoint.deviceClass`, `identityState: discovered` | No explicit managed/unmanaged flag; cannot count 1,500 of 5,000 | **REUSE `endpoint` for all 5,000 devices** | Add `management_state` column |
| 5 | `WazuhConnector.getAgents()` returns agents | Nothing writes agent id / version / status / last-keepalive onto the endpoint | **EXTEND the connector's consumer** | Add a Wazuh agent projection (7 nullable columns on `endpoint`) |
| 6 | `device_agent.status: active\|silent\|revoked` | No ENROLL / OFFLINE / UPGRADE_REQUIRED / DISABLED / DECOMMISSIONED lifecycle | **REUSE `device_agent` untouched** | Add `agent_lifecycle_state` on `endpoint`, **derived** not hand-set |
| 7 | Endpoint list ordered by identity confidence | No fleet-management view: coverage, agent health, unmanaged, version compliance | **REUSE `ReportingService` patterns** | New read-only service + controller |
| 8 | `AwxConnector.launchJob()` with allow-list | No abstraction for Intune / SCCM / GPO / Jamf | **ADAPTER over existing AWX** | `EndpointDeploymentAdapter` interface + AWX implementation + manual fallback |
| 9 | Capabilities `endpoint:read` / `endpoint:write` | No distinct capability for agent lifecycle or policy management | **REUSE both** | Add 3 capabilities, additive only |
| 10 | Audit is hash-chained and reused everywhere | Endpoint admin actions not yet audited (they do not exist yet) | **REUSE `AuditService`** | Audit each new admin action |
| 11 | `BaseConnector.health()` never throws | — | **REUSE** | No change needed; §13 already satisfied |
| 12 | Detection/vulnerability/incident data keyed by `device_id` | Not surfaced in a device-management context | **REUSE existing tables** | Join in the endpoint detail view |

### Explicitly NOT needed

| Tempting | Why it is wrong here |
|---|---|
| A new `Employee` entity | `identity_principal` already is one, with `department` and `groups`. A second would split the population. |
| A new `Device` / `Asset` entity | `endpoint` already models devices including unattributed ones. The brief forbids duplicates. |
| A `wazuh_agent` table | Wazuh is one agent per endpoint. A 1:1 table is columns on `endpoint` wearing a disguise. |
| Widening `device_agent` to hold Wazuh agents | Its unique `(tenant, device)` index and `IdentityService.get()`'s `findOne` would silently start returning a different agent. A quiet behaviour change in existing code is exactly what §2 forbids. |
| Storing Wazuh telemetry in Postgres | §12 forbids it. Agent **identity and status** is domain state (a few thousand rows); process/FIM/alert streams stay in Wazuh's indexer. |
| A custom remote-install mechanism | §8 forbids it. AWX is already configured and already allow-listed. |

---

## 3. Scale assessment

| Data | Rows at target scale | Verdict |
|---|---:|---|
| `identity_principal` (employees) | ~2,000 | Trivial |
| `endpoint` (all devices) | ~5,000 | Trivial — already indexed on `(tenant, device_id)` |
| `device_agent` | ~1,500 | Trivial |
| Wazuh agent projection | 0 new rows — columns on `endpoint` | Free |
| Raw Wazuh telemetry | **Stays in the Wazuh indexer** | Correct by design |

5,000 rows is nothing for PostgreSQL. **The scale risk is not row count — it is the
sync path**: enumerating 1,500 Wazuh agents on a schedule must be one bulk call,
not 1,500 round trips. `WazuhConnector.getAgents({limit: 1000})` is already a
bulk call; the reconciliation must batch its writes to match.

---

## 4. Files that must NOT be changed

| File | Why |
|---|---|
| `src/migrations/*` (8 applied migrations) | Applied. Add a ninth; never edit these. |
| `src/entities/device-agent.entity.ts` | Its uniqueness contract is depended on by `IdentityService.get()` |
| `src/common/audit/hash-chain.ts` | Spec-pinned |
| `src/common/tenancy/tenancy.interceptor.ts` | One-transaction-per-request tenant binding |
| `src/modules/scoring/*` | Five golden tests pinned to the source compendium |
| `src/modules/response/decision-gates.ts` | The eight gates |
| `src/entities/identity-principal.entity.ts` | Already correct for employees — reuse, don't reshape |

## 5. Files that can safely be EXTENDED

| File | Extension |
|---|---|
| `src/entities/endpoint.entity.ts` | **Nullable columns only** + two FKs |
| `src/modules/connectors/adapters/wazuh.connector.ts` | Already extended with `getAgents()`; no further change required |
| `src/modules/identity/identity.service.ts` | Enrich the detail response; do not change its shape |
| `src/common/auth/capabilities.ts` | Append capabilities and grants |
| `src/modules/reporting/*` | Additional report methods |
| `apps/security-web/src/components/Shell.tsx` | Append one nav entry |

---

## 6. Recommended approach

**One migration, additive only.** Twelve nullable columns and two foreign keys on
`endpoint`. No new entity for Employee, Device or Asset. No change to
`device_agent`, `identity_principal` or `location`.

**One new module** (`endpoint-management`) holding: the Wazuh agent
reconciliation, the fleet views, the report set, and the deployment adapter
abstraction. Read-mostly; the only writes are the reconciliation projection and
audited administrative actions.

**Deployment integrates with AWX**, which is already configured, already
allow-listed and already scoped to a single host per job. Intune, SCCM, GPO and
Jamf get declared adapter stubs that report `not_configured` rather than
pretending to work.
