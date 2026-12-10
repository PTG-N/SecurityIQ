import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Pilot lifecycle: policy per device group.
 *
 * Enrolment tokens already carry a `device_group` (decision 9), recorded per
 * use in `agent_enrolment_token_use`, but nothing acted on it: every device
 * of a tenant received the tenant's newest policy.
 *
 * - `device_agent.device_group` (nullable): the group of the token the
 *   device last enrolled with. Backfilled from each device's newest token use.
 * - `agent_policy.device_group` (nullable): NULL is the tenant default; a
 *   value targets that group only. A device in a group that has at least one
 *   policy receives that group's newest policy; every other device receives
 *   the newest default. Versions stay unique per tenant (one sequence), so a
 *   device's target version only ever increases while its group is unchanged.
 *
 * ADDITIVE ONLY: two nullable columns with CHECKs and one index. agent_policy
 * stays insert-only for the app (UPDATE and DELETE were revoked in
 * 1735870000000), so a policy's group can never be changed after publishing.
 */
export class AgentDeviceGroupPolicy1735980000000 implements MigrationInterface {
  name = 'AgentDeviceGroupPolicy1735980000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      ALTER TABLE agent_policy ADD COLUMN device_group text,
        ADD CONSTRAINT agent_policy_device_group_ck
          CHECK (device_group IS NULL OR device_group ~ '^[a-z0-9][a-z0-9._-]{0,63}$')`);
    await q.query(`CREATE INDEX agent_policy_group_version_ix ON agent_policy (tenant_id, device_group, version DESC)`);

    await q.query(`
      ALTER TABLE device_agent ADD COLUMN device_group text,
        ADD CONSTRAINT device_agent_device_group_ck
          CHECK (device_group IS NULL OR device_group ~ '^[a-z0-9][a-z0-9._-]{0,63}$')`);
    await q.query(`
      UPDATE device_agent d SET device_group = u.device_group
        FROM (SELECT DISTINCT ON (tenant_id, device_id) tenant_id, device_id, device_group
                FROM agent_enrolment_token_use
               ORDER BY tenant_id, device_id, used_at DESC) u
       WHERE d.tenant_id = u.tenant_id AND d.device_id = u.device_id AND u.device_group IS NOT NULL`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`ALTER TABLE device_agent DROP COLUMN IF EXISTS device_group`);
    await q.query(`DROP INDEX IF EXISTS agent_policy_group_version_ix`);
    await q.query(`ALTER TABLE agent_policy DROP COLUMN IF EXISTS device_group`);
  }
}
