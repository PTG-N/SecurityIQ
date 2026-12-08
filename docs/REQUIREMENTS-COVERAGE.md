# Requirements Coverage Audit

Honest assessment of the current build against **all 38 pages / 7 parts** of the
SecurityIQ Visual Compendium.

**Headline: roughly 40% of the compendium is implemented.** D1, D3 and D5 have
working vertical slices. **D2 (Human & Process Behavior) and D4 (Communications
& Relationships) have scoring engines but no data pipeline at all** — their
tables have zero writers anywhere in the codebase.

Legend: **BUILT** = implemented and exercised on real data · **PARTIAL** = some
of the page is implemented · **NOT BUILT** = nothing beyond a table or a type.

---

## Summary by dimension

| Part | Dimension | Pages | Coverage | The honest one-liner |
|---|---|---|:--:|---|
| 1 | Foundational models | 1–5 | ~35% | Ontology spine exists; the 10 pillars and L1–L6 layering do not |
| 2 | **D1 Endpoint Identity** | 6–10 | **~55%** | Confidence model is complete; multi-source resolution is not |
| 3 | **D2 Human & Process Behavior** | 11–15 | **~15%** | Scoring engine only. No telemetry, no sessions, no lineage |
| 4 | **D3 AI Agent Identity & Behavior** | 16–20 | **~60%** | Strongest area. Observation and scoring work; runtime enforcement does not |
| 5 | **D4 Communications & Relationships** | 21–25 | **~15%** | Scoring engine only. No connection data ever ingested |
| 6 | D5 Risk & Change | 26–30 | ~55% | Risk synthesis works; change detection does not exist |
| 7 | Cross-cutting | 31–38 | ~50% | Rule lifecycle, decision gates, AI reasoning and KPIs are real |

---

## PART 1 · Solution View & Foundational Models (p.1–5)

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.1 | Five dimensions in one view | PARTIAL | 3 of 5 dimensions carry data end to end |
| p.2 | 10 foundational ontology domains, L1–L6 layering | NOT BUILT | Only a single vertical TTL file exists. No universal/domain/business/contextual/operational/intelligence layering |
| p.3 | Intelligence spine: collect→enrich→correlate→reason→decide→act&learn | PARTIAL | Collect ✓ · Enrich (single source only) · **Correlate ✗** · Reason ✓ · Decide ✓ · Act (delegated, not executed) · **Learn ✗** |
| p.4 | ~45 core entities, ~120 attributes, ~85 relationship types | PARTIAL | 25 tables, ~18 predicates declared, **3 predicates actually projected to Neo4j** (`VIOLATES`, `ABOUT`, `APPLIED_TO`) |
| p.5 | 15 standard relationship patterns | PARTIAL | Declared in TTL; 12 of 15 are never written by any code path |

---

## PART 2 · D1 Endpoint Identity (p.6–10) — ~55%

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.6 | 10 identity building blocks | PARTIAL | **4 of 10 populated**: device, platform, management, configuration. Missing: ownership, location/network, business, security, lifecycle detail, relationship identity |
| p.6 | Lifecycle: discover→identify→validate→enrich→maintain→retire | PARTIAL | States exist and transition; no retire/decommission path |
| p.7 | Core entities: Owner, Platform, ManagementSystem, Location/Site, NetworkZone, Certificates, BusinessContext, LinkedSystems | PARTIAL | Stored as **columns on `endpoint`, not as entities**. No Site, no Certificate, no LinkedSystem records. Org → BU → Site → Zone hierarchy **not built** |
| p.8 | Canonical attribute profile + metadata chips | PARTIAL | Evidence carries source/observed_at/authority/confidence/sensitivity ✓. `effective_at`, `freshness`, `verification_state` **not surfaced** |
| p.9 | **7-step evidence intake** (normalize→match→dedupe→corroborate→resolve conflict→freshness→classify) | **NOT BUILT** | Only one evidence source exists, so there is nothing to match, dedupe, corroborate or reconcile. **This is the single biggest D1 gap** |
| p.9 | 7 rule families, 6 quality outcomes, conflict exception loop | NOT BUILT | No `valid/provisional/conflicting/stale/incomplete/rejected` outcome model; no conflict quarantine or analyst override |
| p.10 | Confidence & scoring model | **BUILT** | All 5 weighted components, bands, boosters/penalties, explainability card. Golden test pins **93.8 TRUSTED** |

---

## PART 3 · D2 Human & Process Behavior (p.11–15) — ~15%

**This part is essentially not built.** There is no process, session, file,
registry or network telemetry anywhere in the system.

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.11 | Two-layer model; 7-step pipeline (telemetry→sessionization→lineage→baseline→context→explanation→decision) | **NOT BUILT** | No stage of this pipeline exists |
| p.12 | Session boundary, process lineage graph, parent/child chains | **NOT BUILT** | **No `session` or `process_event` table exists at all** |
| p.13 | Session/process/resource/network signals; 8 derived features (rarity, frequency, peer prevalence, sequence novelty, time-of-day deviation, path sensitivity, privilege delta, parent-child unusualness) | **NOT BUILT** | **Zero of the 8 derived features are computed** |
| p.14 | 8 detection rule types (atomic, sequence, threshold, rarity, baseline deviation, policy violation, contextual) | PARTIAL | The agent rule engine does **atomic and threshold only**. **Sequence, rarity and baseline-deviation rules are not possible** without the telemetry above |
| p.15 | Behavioral risk model + baseline learning | PARTIAL | Scoring engine complete with golden test (**71 CONTAIN WITH APPROVAL**), warm-up/sample governance functions written — **but nothing feeds them and no baseline is ever learned or stored** |

---

## PART 4 · D3 AI Agent Identity & Behavior (p.16–20) — ~60%

Strongest area, and the genuine differentiator.

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.16 | 8-step lifecycle: discover→identify→register→authorize→observe→verify→constrain→learn | PARTIAL | Identify ✓ Register ✓ Observe ✓ Verify ✓ Constrain (state change only) · **Discover ✗** (agents must be registered manually) · **Learn ✗** |
| p.16 | 7 runtime controls (tool allow/deny, scoped credentials, data boundaries, human approval, rate limits, sandboxing, suspend/kill) | **NOT BUILT** | These require a runtime interception point. SecurityIQ **observes and scores; it does not enforce at agent runtime** |
| p.17 | Identity/execution/capability/interaction/governance entities; delegation provenance | PARTIAL | Agent, capability, action, governance entities ✓. Delegation chain and correlation IDs stored but **not traversed** |
| p.18 | Agent passport, 8 derived runtime signals, inventory, granted-vs-used | PARTIAL | Passport ✓ Inventory ✓ **Granted-vs-used ✓ (working, visible in UI)**. **1 of 8 derived runtime signals** computed (guardrail failures). Missing: tool-chain novelty, permission-use ratio, data-scope drift, prompt-risk, outcome divergence, autonomy level, first-seen tool |
| p.19 | 5 policy layers, intent contract, 8 runtime guardrails, action decision tree, 6 decision outcomes, expiring exception, fail-safe | PARTIAL | Guardrail and exception **entities** with boundary/enforcement/failure-behaviour ✓, auto-expiry constraint ✓. **The action decision tree is not implemented as a runtime evaluator.** No intent-contract object. No fail-safe path |
| p.20 | Agent risk + 4-point intent verification + 8 mismatch classes | **BUILT** | All 6 weighted components, bands, mismatch classes, blocked-outcome mitigation with repeat-probing logic. Golden test pins **65 SUSPEND**. Tool drift and data-scope drift detected on real seeded data |

---

## PART 5 · D4 Communications & Relationships (p.21–25) — ~15%

**`connection_event` has zero writers anywhere in the codebase.** The table
exists; nothing populates it.

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.21 | 7-step pipeline (connection→entity resolution→session attribution→trust enrichment→baseline→path analysis→risk signal) | **NOT BUILT** | No stage exists |
| p.22 | Origin actors → communication context → destinations; trust annotations | **NOT BUILT** | No destination store, no transport/auth-context/zone modelling |
| p.23 | Connection/destination/trust/attribution attributes; 11 derived relationship signals; evidence quality sensor | **NOT BUILT** | **Zero of the 11 derived signals** computed |
| p.24 | 6 policy layers, 7 communication rules, trust states, 7 outcomes | PARTIAL | Trust states and outcome mapping exist **as constants only**; no policy evaluation |
| p.25 | Relationship risk + lateral movement + blast radius | PARTIAL | Scoring engine complete with golden test (**58 INVESTIGATE**), blast-radius comparison function ✓ — **but the graph query returns nothing because `CONNECTS_TO` edges are never created** |

---

## PART 6 · D5 Risk & Change (p.26–30) — ~55%

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.26 | 9-step flow; continuous change domains; D1–D4 feeding D5 | PARTIAL | D1 feeds D5 ✓. **D2, D3 and D4 inputs are hardcoded to 0** in `assessEndpoint` because no data exists |
| p.27 | Change/exposure/threat/risk/control entities | PARTIAL | `risk_case` ✓ `control` ✓. **No vulnerability, indicator, threat or ATT&CK-technique tables** |
| p.28 | Change event envelope, prior/current verified state, timeline, duration | **NOT BUILT** | `change_event` table exists with **zero writers**. No drift detection |
| p.29 | 8-step prioritization, 8 rule families, 4×4 matrix, hard constraints, DEC-RISK-031, overrides, suppression | **MOSTLY BUILT** | Hard constraints ✓ (CVSS-only cap, stale/unverified control refusal, identity gate, human approval, evidence preservation). DEC-RISK-031 ✓. Force-elevation overrides ✓. **4×4 matrix not explicit; time-bound suppression not built** |
| p.30 | Composite score, confidence gate, control waterfall, bands, trend, scenarios, decision object | **MOSTLY BUILT** | Golden test pins **59.8 ELEVATED P2**. Waterfall ✓ Confidence gate ✓ Scenario projection ✓ (function). **Trend timeline not built** |

---

## PART 7 · Cross-Cutting (p.31–38) — ~50%

| Page | Requirement | Status | Detail |
|---|---|---|---|
| p.31 | Policy metadata: 7 blocks, lifecycle, immutable version lineage, assurance | PARTIAL | Entity + `policy_version` table ✓ with UPDATE/DELETE revoked at DB level. **No lifecycle service — `policy_version` has 0 rows.** No assurance/test tracking |
| p.32 | Rule metadata: 5 axes, 7 dimensions, evaluation flow, governed lifecycle, receipt | **BUILT** | draft→simulate→shadow→active→review→deprecated with **shadow-FPR gate and 30-evaluation minimum before activation**; separation of duties enforced in code and by CHECK constraint |
| p.33 | Guardrail metadata: 8 blocks, fail-safe paths, exception lifecycle | PARTIAL | Entity with boundary/enforcement point/failure behaviour/timeout ✓. **No evaluation engine, no exception workflow service** |
| p.34 | Graph metadata: node/edge anatomy, provenance, bitemporal, truth status, governance, 8 operations | PARTIAL | Bitemporal columns ✓ provenance ✓ projection ✓. **Truth status, merge/split/infer/expire operations not built** |
| p.35 | AI reasoning: 8 steps, 5 lenses, hypotheses, evidence roles, guarded AI role, calibration, audit receipt | **BUILT** but **not wired** | Service works and is tested — competing hypotheses, `net = max(0, support − contradiction)`, grounding gate, tamper-evident receipt. **The API never calls it: `ai_reasoning_receipt` has 0 rows** |
| p.36 | 9-stage SecOps × 6 roles, automation levels, decision gates, SLA, close the loop | PARTIAL | **All 8 decision gates built and enforced** ✓ Automation levels ✓ SLA targets ✓. **No 9-stage workflow, no playbooks, no recovery/learn stages, no RACI** |
| p.37 | Inbound/outbound integrations, patterns, deployment flexibility, trust controls | PARTIAL | **3 connectors** (Wazuh, GVM, AWX) with full metadata ✓. Missing: SIEM, SOAR, IAM/PAM, DLP, TIP, CSPM, MDM |
| p.38 | Business outcomes, capability spine, KPI scorecard | **BUILT** | 7 KPIs measured against configurable targets, rendering live |

---

## What this means practically

**The agent on the laptop does discovery and rule validation — it does not do
D2 or D4.** Process lineage, file/registry activity, privilege changes,
sessions, network connections and destination trust are all *runtime telemetry*
the current agent never collects. Under the PTG strategy that is **Wazuh's job**
— which is why the Wazuh connector exists. But the connector currently maps only
`syscollector` inventory (hardware, OS, packages, ports). It does **not** map
Wazuh alerts, FIM events or process telemetry, which is what would actually
light up D2.

**The shortest path to real D2/D4 coverage is therefore not more agent work —
it is extending the Wazuh connector**, because Wazuh already collects exactly
the telemetry those two dimensions need.

### Ranked gaps

| # | Gap | Why it matters | Rough effort |
|---|---|---|---|
| 1 | **D2 pipeline** — session, process lineage, 8 derived features | An entire dimension is absent; sequence and rarity detection are impossible without it | 4–6 wks |
| 2 | **D4 pipeline** — connections, destination trust, path analysis | An entire dimension is absent; blast radius returns empty | 4–6 wks |
| 3 | **D1 multi-source resolution** (p.9) | With one source there is no corroboration, so confidence is structurally capped near 73 | 3–4 wks |
| 4 | **Wire the AI service into the API** | It works and is tested but nothing calls it | 3–5 days |
| 5 | **Change detection** (p.28) | D5 cannot see drift, only current failures | 2–3 wks |
| 6 | **Guardrail evaluation engine** (p.19, p.33) | Guardrails are recorded but never evaluated | 2–3 wks |
| 7 | **Policy lifecycle service** (p.31) | Rules have a governed lifecycle; policies do not | 1–2 wks |
| 8 | **Agent discovery** (p.16) | Shadow agents cannot be found if agents must self-register | 2–3 wks |

