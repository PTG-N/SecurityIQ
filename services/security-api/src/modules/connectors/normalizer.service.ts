/**
 * RETIRED (decision 13, 14 Dec 2026). The open-source connector module that
 * lived in this folder was removed: SecurityIQ reads only its own agent.
 *
 * This file stays for one reason: agent-control's SR-24 source drift guard
 * (agent-command.service.spec.ts) reads it to prove that D1 identity
 * rescoring selects evidence by subject_type 'endpoint' only, so the agent's
 * self-reported command results (subject_type 'endpoint_self_report') can
 * never count as identity evidence. The control-plane lane should repoint
 * that guard (docs/agent/proposals/product-sr24-drift-guard.md); then this
 * file can be deleted. Nothing imports it.
 */

/** The evidence a D1 rescore may read: one row per source, endpoint subjects only. $1 tenant, $2 device. */
export const ENDPOINT_EVIDENCE_SOURCES_SQL = `
  SELECT DISTINCT ON (source_system) source_system, authority, observed_at
    FROM evidence
   WHERE tenant_id = $1 AND subject_type = 'endpoint' AND subject_id = $2
   ORDER BY source_system, observed_at DESC`;
