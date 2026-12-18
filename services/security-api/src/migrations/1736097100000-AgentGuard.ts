import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Lane agentctl (docs/agent/AGENT-CONTROL-GUARDRAILS.md): agent control and
 * guardrails.
 *
 * - agent_guard_setting: one row per tenant: guardrail settings, checked
 *   against hard limits in code (agent-guard/limits.ts).
 * - agent_guard_decision: every guardrail decision (append only).
 * - agent_protected_asset: protected devices, tags, processes and paths.
 * - agent_guard_request: two-person requests (uninstall tokens, offline
 *   codes, kill switches, protected overrides and removals, blast-radius
 *   approvals, group safe mode). The CHECK makes approver <> requester.
 * - agent_guard_kill_switch, agent_guard_safe_mode, agent_guard_module_toggle:
 *   fleet control state compiled into the signed `agentctl` section.
 * - agent_rollout, agent_version_pin: staged agent-binary rollouts and
 *   per-group pins.
 * - agent_offline_code_state: per device, the offline-code generation the
 *   device holds (the code itself is never stored).
 *
 * ADDITIVE ONLY: new tables with FORCED row-level security. DELETE is granted
 * only on agent_version_pin and agent_guard_module_toggle (configuration,
 * audited in audit_log); never on decisions or requests.
 */
export class AgentGuard1736097100000 implements MigrationInterface {
  name = 'AgentGuard1736097100000';

  public async up(q: QueryRunner): Promise<void> {
    await q.query(`
      CREATE TABLE agent_guard_setting (
        tenant_id   uuid PRIMARY KEY REFERENCES tenant(id),
        settings    jsonb NOT NULL DEFAULT '{}'::jsonb,
        updated_by  text NOT NULL,
        updated_at  timestamptz NOT NULL DEFAULT now()
      )`);
    await q.query(`
      CREATE TABLE agent_guard_decision (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        at            timestamptz NOT NULL DEFAULT now(),
        actor         text NOT NULL,
        rule          text NOT NULL,
        outcome       text NOT NULL,
        command_type  text,
        device_id     text,
        detail        jsonb NOT NULL DEFAULT '{}'::jsonb,
        CONSTRAINT agent_guard_decision_outcome_ck CHECK (outcome IN ('allowed', 'refused', 'needs_approval', 'recorded'))
      )`);
    await q.query(`CREATE INDEX agent_guard_decision_at_idx ON agent_guard_decision (tenant_id, at DESC)`);
    await q.query(`
      CREATE TABLE agent_protected_asset (
        id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        kind        text NOT NULL,
        value       text NOT NULL,
        reason      text NOT NULL DEFAULT '',
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        removed_by  text,
        removed_at  timestamptz,
        CONSTRAINT agent_protected_asset_kind_ck CHECK (kind IN ('device', 'tag', 'process', 'path')),
        CONSTRAINT agent_protected_asset_size_ck CHECK (length(value) BETWEEN 1 AND 1024 AND length(reason) <= 500)
      )`);
    await q.query(`CREATE UNIQUE INDEX agent_protected_asset_live_uk ON agent_protected_asset (tenant_id, kind, value) WHERE removed_at IS NULL`);
    await q.query(`
      CREATE TABLE agent_guard_request (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        kind          text NOT NULL,
        params        jsonb NOT NULL DEFAULT '{}'::jsonb,
        reason        text NOT NULL,
        state         text NOT NULL DEFAULT 'pending',
        requested_by  text NOT NULL,
        requested_at  timestamptz NOT NULL DEFAULT now(),
        decided_by    text,
        decided_at    timestamptz,
        expires_at    timestamptz NOT NULL,
        used_at       timestamptz,
        result        jsonb,
        CONSTRAINT agent_guard_request_kind_ck CHECK (kind IN ('uninstall_token', 'offline_code', 'kill_switch', 'protected_override',
          'protected_removal', 'blast_radius', 'group_safe_mode')),
        CONSTRAINT agent_guard_request_state_ck CHECK (state IN ('pending', 'approved', 'rejected', 'expired', 'used')),
        CONSTRAINT agent_guard_request_two_person_ck CHECK (decided_by IS NULL OR decided_by <> requested_by),
        CONSTRAINT agent_guard_request_reason_ck CHECK (length(reason) BETWEEN 3 AND 500)
      )`);
    await q.query(`CREATE INDEX agent_guard_request_open_idx ON agent_guard_request (tenant_id, kind, state)`);
    await q.query(`
      CREATE TABLE agent_guard_kill_switch (
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        feature     text NOT NULL,
        engaged     boolean NOT NULL,
        changed_by  text NOT NULL,
        approved_by text NOT NULL,
        changed_at  timestamptz NOT NULL DEFAULT now(),
        request_id  uuid,
        PRIMARY KEY (tenant_id, feature),
        CONSTRAINT agent_guard_kill_switch_feature_ck CHECK (feature IN ('process_block', 'quarantine', 'isolation', 'firewall',
          'device_control', 'dlp_block', 'config_enforce', 'web_filter', 'software_changes')),
        CONSTRAINT agent_guard_kill_switch_two_person_ck CHECK (approved_by <> changed_by)
      )`);
    await q.query(`
      CREATE TABLE agent_guard_safe_mode (
        tenant_id   uuid NOT NULL REFERENCES tenant(id),
        scope       text NOT NULL,
        target      text NOT NULL,
        engaged     boolean NOT NULL,
        reason      text NOT NULL DEFAULT '',
        changed_by  text NOT NULL,
        changed_at  timestamptz NOT NULL DEFAULT now(),
        command_id  uuid,
        PRIMARY KEY (tenant_id, scope, target),
        CONSTRAINT agent_guard_safe_mode_scope_ck CHECK (scope IN ('device', 'group'))
      )`);
    await q.query(`
      CREATE TABLE agent_guard_module_toggle (
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        device_group  text NOT NULL DEFAULT '',
        module        text NOT NULL,
        enabled       boolean NOT NULL,
        changed_by    text NOT NULL,
        changed_at    timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, device_group, module),
        CONSTRAINT agent_guard_module_toggle_module_ck CHECK (module ~ '^[a-z][a-z0-9_-]{0,31}$')
      )`);
    await q.query(`
      CREATE TABLE agent_rollout (
        id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       uuid NOT NULL REFERENCES tenant(id),
        version         text NOT NULL,
        state           text NOT NULL DEFAULT 'running',
        rings           jsonb NOT NULL,
        current_ring    integer NOT NULL DEFAULT 0,
        ring_opened_at  timestamptz NOT NULL DEFAULT now(),
        soak_minutes    integer NOT NULL,
        thresholds      jsonb NOT NULL,
        pilot_groups    text[] NOT NULL DEFAULT '{}',
        health          jsonb,
        state_reason    text,
        created_by      text NOT NULL,
        created_at      timestamptz NOT NULL DEFAULT now(),
        updated_at      timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT agent_rollout_state_ck CHECK (state IN ('running', 'paused', 'halted', 'rolled_back', 'completed')),
        CONSTRAINT agent_rollout_version_ck CHECK (version ~ '^[0-9][0-9.]{0,63}$'),
        CONSTRAINT agent_rollout_soak_ck CHECK (soak_minutes BETWEEN 1 AND 10080)
      )`);
    await q.query(`CREATE UNIQUE INDEX agent_rollout_version_uk ON agent_rollout (tenant_id, version)`);
    await q.query(`
      CREATE TABLE agent_version_pin (
        tenant_id     uuid NOT NULL REFERENCES tenant(id),
        device_group  text NOT NULL,
        version       text NOT NULL,
        reason        text NOT NULL DEFAULT '',
        pinned_by     text NOT NULL,
        pinned_at     timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, device_group),
        CONSTRAINT agent_version_pin_version_ck CHECK (version ~ '^[0-9][0-9.]{0,63}$')
      )`);
    await q.query(`
      CREATE TABLE agent_offline_code_state (
        tenant_id             uuid NOT NULL REFERENCES tenant(id),
        device_id             text NOT NULL,
        generation            integer NOT NULL DEFAULT 1,
        delivered_generation  integer,
        command_id            uuid,
        issued_at             timestamptz,
        revealed_at           timestamptz,
        PRIMARY KEY (tenant_id, device_id)
      )`);
    const tables: Array<[string, boolean]> = [
      ['agent_guard_setting', false], ['agent_guard_decision', false], ['agent_protected_asset', false], ['agent_guard_request', false],
      ['agent_guard_kill_switch', false], ['agent_guard_safe_mode', false], ['agent_guard_module_toggle', true], ['agent_rollout', false],
      ['agent_version_pin', true], ['agent_offline_code_state', false],
    ];
    for (const [t, del] of tables) {
      await q.query(`ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY`);
      await q.query(`ALTER TABLE ${t} FORCE ROW LEVEL SECURITY`);
      await q.query(`
        CREATE POLICY ${t}_tenant_isolation ON ${t}
          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
          WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`);
      await q.query(`GRANT SELECT, INSERT, UPDATE${del ? ', DELETE' : ''} ON ${t} TO securityiq_app`);
      if (!del) await q.query(`REVOKE DELETE, TRUNCATE ON ${t} FROM securityiq_app`);
    }
  }

  public async down(q: QueryRunner): Promise<void> {
    for (const t of ['agent_offline_code_state', 'agent_version_pin', 'agent_rollout', 'agent_guard_module_toggle', 'agent_guard_safe_mode',
      'agent_guard_kill_switch', 'agent_guard_request', 'agent_protected_asset', 'agent_guard_decision', 'agent_guard_setting']) {
      await q.query(`DROP TABLE IF EXISTS ${t}`);
    }
  }
}
