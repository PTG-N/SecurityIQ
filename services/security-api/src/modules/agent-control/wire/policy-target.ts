/**
 * Which policy a device receives (migration 1735980000000).
 *
 * `agent_policy.device_group` NULL is the tenant default. A device whose
 * group has at least one policy receives that group's newest; every other
 * device (no group, or a group without a policy) receives the newest
 * default. Versions are one sequence per tenant, so the target only ever
 * moves up while the device stays in its group.
 *
 * Dependency-free: shared by AgentPolicyService and the Postgres self-check.
 */
import { DEVICE_GROUP_RE } from './enrolment-tokens';

/** $1 tenant id, $2 the device's group (NULL for none). One row or none. */
export const TARGET_POLICY_SQL = `
  SELECT id, tenant_id, version, sections, signature, device_group, created_by, created_at
    FROM agent_policy
   WHERE tenant_id = $1 AND (device_group IS NULL OR device_group = $2::text)
   ORDER BY (device_group IS NOT NULL) DESC, version DESC
   LIMIT 1`;

/** $1 tenant id, $2 limit. Newest first; metadata only. */
export const LIST_POLICIES_SQL = `
  SELECT version, device_group, sections, created_by, created_at
    FROM agent_policy
   WHERE tenant_id = $1
   ORDER BY version DESC
   LIMIT $2`;

export class PolicyGroupError extends Error {}

/** Normalise the operator's `device_group`: absent/null/'' = tenant default. */
export function parsePolicyGroup(v: unknown): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string' || !DEVICE_GROUP_RE.test(v)) {
    throw new PolicyGroupError('device_group must be lowercase letters, digits, . _ - (at most 64), or absent for the tenant default.');
  }
  return v;
}

/**
 * Whether the server should (still) send `target` to a device that applied
 * `applied`: only a higher version (agents refuse a lower one).
 */
export function policyIsNewer(targetVersion: string | number | null | undefined, applied: string | null | undefined): boolean {
  if (targetVersion === null || targetVersion === undefined) return false;
  const a = applied && /^\d{1,18}$/.test(applied) ? BigInt(applied) : BigInt(0);
  return BigInt(String(targetVersion)) > a;
}

/**
 * $1 tenant id, $2 group (NULL = default). Active devices that receive a
 * policy of this group: the group's members, or for the default every
 * device whose group has no policy of its own.
 */
export const TARGETED_DEVICES_SQL = `
  SELECT count(*)::int AS n FROM device_agent d
   WHERE d.tenant_id = $1 AND d.status = 'active'
     AND CASE WHEN $2::text IS NULL
              THEN d.device_group IS NULL OR NOT EXISTS (
                     SELECT 1 FROM agent_policy p WHERE p.tenant_id = d.tenant_id AND p.device_group = d.device_group)
              ELSE d.device_group = $2::text END`;
