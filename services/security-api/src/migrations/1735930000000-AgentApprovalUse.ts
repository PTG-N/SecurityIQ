import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * SR-02 (security review 2026-12-10): a decision-gate approval authorises
 * ONE agent command. A row here records that the approval of a response
 * action was spent on a command; UNIQUE (response_action_id) makes a second
 * command for the same approved action impossible, including two issued
 * concurrently (the second insert waits for the first to commit, then
 * conflicts).
 *
 * ADDITIVE ONLY: one new table. The command FK is DEFERRABLE INITIALLY
 * DEFERRED because the approval is consumed before the command row is
 * written (a refusal must leave no command behind).
 *
 * FORCED row-level security; the app may INSERT and SELECT only (no UPDATE,
 * no DELETE: an approval cannot be "un-spent").
 */
export class AgentApprovalUse1735930000000 implements MigrationInterface {
  name = 'AgentApprovalUse1735930000000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_approval_use (
        id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id           uuid NOT NULL REFERENCES tenant(id),
        response_action_id  uuid NOT NULL,
        evaluation_id       uuid NOT NULL,
        command_id          uuid NOT NULL REFERENCES agent_command(id) DEFERRABLE INITIALLY DEFERRED,
        device_id           text NOT NULL,
        command_type        text NOT NULL,
        consumed_at         timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_approval_use_action_uk UNIQUE (response_action_id),
        CONSTRAINT agent_approval_use_command_uk UNIQUE (command_id)
      )`);
    await q.query(`ALTER TABLE agent_approval_use ENABLE ROW LEVEL SECURITY`);
    await q.query(`ALTER TABLE agent_approval_use FORCE ROW LEVEL SECURITY`);
    await q.query(`
      CREATE POLICY agent_approval_use_tenant_isolation ON agent_approval_use
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    `);
    await q.query(`GRANT SELECT, INSERT ON agent_approval_use TO securityiq_app`);
    await q.query(`REVOKE UPDATE, DELETE ON agent_approval_use FROM securityiq_app`);
  }

  public async down(q: QueryRunner): Promise<void> {
    await q.query(`DROP TABLE IF EXISTS agent_approval_use`);
  }
}
