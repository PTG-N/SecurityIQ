# Control plane: command results are self-reported evidence (SR-24)

Status: **implemented on `lane/control-plane` (round 10, 10 Dec 2026)** for
everything inside the lane. Three follow-ups need other owners (below). No
contract change.

## What changed (agent-control only)

`AgentCommandService.settleResponseAction` used to store every agent
`CommandResult` as `evidence` with `authority: 'authoritative'`,
`confidence: 1.0`, `subject_type` = the action's target type (`endpoint`).
New rows (`agentResultEvidence` in `agent-command.service.ts`) are:

| Column | Before | Now |
| --- | --- | --- |
| `authority` | `authoritative` | `self_reported` (new value; `evidence.authority` is free text, no CHECK, so no migration) |
| `subject_type` | `endpoint` | `endpoint_self_report` (subject id is still the device id) |
| `confidence` | 1.0 | 0.5 |
| `body` | result fields | + `selfReported: true`, `verification: 'unverified_self_report'`, `targetType`, a note |

The response action's `outcome` gains `selfReported: true` and
`verification: 'unverified_self_report'`; `verification_status` stays
untouched (NULL), as before. The `Evidence` entity's `authority` type gains
`'self_reported'` (additive). **Existing rows are not changed.**

## Who reads it (audited 10 Dec 2026)

- **Decision gates** (`modules/response/decision-gates.ts`): read no
  evidence rows. `evidence_threshold` counts `risk_case.evidence_ids`,
  which nothing in agent-control appends to. Not edited (rule 8). A spec
  guards that the gates still mention no `Evidence`/`authority`.
- **D1 identity confidence** (`modules/connectors/normalizer.service.ts`
  `rescoreConfidence`): reads the newest row per `source_system` with
  `subject_type = 'endpoint'`. Before this change an agent command result
  was such a row: it counted as fresh, **authoritative** identity evidence
  from `securityiq-agent` (freshness and source authority). The new subject
  type keeps it out. A spec pins that query's filter so a change there is
  noticed. Scoring engines (`modules/scoring/*`) are not touched.
- **Incident view** (`endpoint-security/incident-view.service.ts`): reads by
  subject id only, so the result is still shown.
- **Coverage** (`endpoint-policy.service.ts`): counts `file_integrity` only.

## Asks for other owners

1. **connectors / identity owner:** in `rescoreConfidence`, exclude
   `authority = 'self_reported'` explicitly (defence in depth, in case a
   later writer uses `subject_type = 'endpoint'`), and give
   `AUTHORITY_SCORE` in `identity/confidence-inputs.ts` a `self_reported`
   entry (0) or skip such sources: today an unknown authority would make
   `sourceAuthority` NaN.
2. **Old rows:** agent results written before round 10 keep
   `authority = 'authoritative'` with `subject_type = 'endpoint'`. They only
   influence D1 while they are the newest `securityiq-agent` row for a
   device (the next posture report supersedes them). If that is not
   acceptable, the same `rescoreConfidence` query can also skip
   `evidence_type = 'remediation_result' AND source_system = 'securityiq-agent'`.
   We did not rewrite history (evidence is never altered, p.29).
3. **Containment verification (security lead / response owner):** WIRE.md
   asks the server to confirm isolation from another source (missing
   heartbeats, peers' network telemetry) before treating it as verified.
   Nothing sets `verification_status = 'verified'` for agent operations
   today, which is the honest state. A verifier job is a separate design.
4. **Posture snapshots** (`agent-posture.service.ts`) are also the device's
   own report and are stored `authoritative` as identity evidence. That is
   the posture model as designed (SR-01 authenticated it) and outside
   SR-24; flagged for the security lead to decide.
5. **core:** update `STATUS.md` (SR-24 row → fixed in the control plane,
   follow-ups 1–3 open).
